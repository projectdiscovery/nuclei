package ssl

import (
	"context"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cespare/xxhash"
	"github.com/fatih/structs"
	"github.com/pkg/errors"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/network/networkclientpool"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/requesterr"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// Request is a request for the SSL protocol
type Request struct {
	// Operators for the current request go here.
	operators.Operators `yaml:",inline,omitempty" json:",inline,omitempty"`
	CompiledOperators   *operators.Operators `yaml:"-" json:"-"`

	// ID is the optional id of the request
	ID string `yaml:"id,omitempty" json:"id,omitempty" jsonschema:"title=id of the request,description=ID of the request"`

	// description: |
	//   Address contains address for the request
	Address string `yaml:"address,omitempty" json:"address,omitempty" jsonschema:"title=address for the ssl request,description=Address contains address for the request"`
	// description: |
	//   Minimum tls version - auto if not specified.
	// values:
	//   - "sslv3"
	//   - "tls10"
	//   - "tls11"
	//   - "tls12"
	//   - "tls13"
	MinVersion string `yaml:"min_version,omitempty" json:"min_version,omitempty" jsonschema:"title=Min. TLS version,description=Minimum tls version - automatic if not specified.,enum=sslv3,enum=tls10,enum=tls11,enum=tls12,enum=tls13"`
	// description: |
	//   Max tls version - auto if not specified.
	// values:
	//   - "sslv3"
	//   - "tls10"
	//   - "tls11"
	//   - "tls12"
	//   - "tls13"
	MaxVersion string `yaml:"max_version,omitempty" json:"max_version,omitempty" jsonschema:"title=Max. TLS version,description=Max tls version - automatic if not specified.,enum=sslv3,enum=tls10,enum=tls11,enum=tls12,enum=tls13"`
	// description: |
	//   Client Cipher Suites  - auto if not specified.
	CipherSuites []string `yaml:"cipher_suites,omitempty" json:"cipher_suites,omitempty"`
	// description: |
	//   Tls Scan Mode - auto if not specified
	// values:
	//   - "ctls"
	//   - "ztls"
	//   - "auto"
	//	 - "openssl" # reverts to "auto" is openssl is not installed
	ScanMode string `yaml:"scan_mode,omitempty" json:"scan_mode,omitempty" jsonschema:"title=Scan Mode,description=Scan Mode - auto if not specified.,enum=ctls,enum=ztls,enum=auto"`
	// description: |
	//   TLS Versions Enum - false if not specified
	//   Enumerates supported TLS versions
	TLSVersionsEnum bool `yaml:"tls_version_enum,omitempty" json:"tls_version_enum,omitempty" jsonschema:"title=Enumerate Versions,description=Enumerate Version - false if not specified"`
	// description: |
	//   TLS Ciphers Enum - false if not specified
	//   Enumerates supported TLS ciphers
	TLSCiphersEnum bool `yaml:"tls_cipher_enum,omitempty" json:"tls_cipher_enum,omitempty" jsonschema:"title=Enumerate Ciphers,description=Enumerate Ciphers - false if not specified"`
	// description: |
	//  TLS Cipher types to enumerate
	// values:
	//   - "insecure" (default)
	//   - "weak"
	//   - "secure"
	//   - "all"
	TLSCipherTypes []string `yaml:"tls_cipher_types,omitempty" json:"tls_cipher_types,omitempty" jsonschema:"title=TLS Cipher Types,description=TLS Cipher Types to enumerate,enum=weak,enum=secure,enum=insecure,enum=all"`

	// cache any variables that may be needed for operation.
	dialer *fastdialer.Dialer
	tlsx   *tlsx.Service
	// tlsxFallback is tried when tlsx fails behind a proxy, where auto mode is
	// replaced by a ctls to ztls chain because openssl cannot use the proxy.
	tlsxFallback *tlsx.Service
	options      *protocols.ExecutorOptions
}

// TmplClusterKey generates a unique key for the request
// to be used in the clustering process.
func (request *Request) TmplClusterKey() uint64 {
	inp := fmt.Sprintf("%s-%s-%t-%t-%s-%t", request.Address, request.ScanMode, request.TLSCiphersEnum, request.TLSVersionsEnum, strings.Join(request.TLSCipherTypes, ","), request.operatorsReadRevoked())
	return xxhash.Sum64String(inp)
}

// IsClusterable returns true if the request is eligible to be clustered.
// Error matchers are excluded: the cluster executer only shares responses, so
// a failed request would never reach them.
func (request *Request) IsClusterable() bool {
	// nolint
	return !(len(request.CipherSuites) > 0 || request.MinVersion != "" || request.MaxVersion != "" || request.HasErrorMatchers())
}

// Compile compiles the request generators preparing any requests possible.
func (request *Request) Compile(options *protocols.ExecutorOptions) error {
	request.options = options

	client, err := networkclientpool.Get(options.Options, &networkclientpool.Configuration{
		CustomDialer:    options.CustomFastdialer,
		TunnelHTTPProxy: true,
	})
	if err != nil {
		return errkit.Wrap(err, "could not get network client")
	}
	request.dialer = client
	// the scan-mode check below ignores case, and tlsx and the checks after it
	// know only the lower case names
	request.ScanMode = strings.ToLower(strings.TrimSpace(request.ScanMode))
	switch {
	//validate scanmode
	case request.ScanMode == "":
		request.ScanMode = "auto"

	case !stringsutil.EqualFoldAny(request.ScanMode, "auto", "openssl", "ztls", "ctls"):
		return errkit.Newf("template %v does not contain valid scan-mode", request.TemplateID)

	case request.ScanMode == "openssl" && !openssl.IsAvailable():
		// if openssl is not installed instead of failing "auto" scanmode is used
		request.ScanMode = "auto"

	case request.ScanMode == "openssl" && (options.Options.AliveHttpProxy != "" || options.Options.AliveSocksProxy != ""):
		// openssl mode runs s_client, which would connect to the target
		// directly and bypass -proxy
		request.ScanMode = "auto"
	}
	if request.TLSCiphersEnum {
		// cipher enumeration requires tls version enumeration first
		request.TLSVersionsEnum = true
	}
	if request.TLSCiphersEnum && len(request.TLSCipherTypes) == 0 {
		// by default only look for insecure ciphers
		request.TLSCipherTypes = []string{"insecure"}
	}

	tlsxOptions := &clients.Options{
		ScanMode:          request.ScanMode,
		Expired:           true,
		SelfSigned:        true,
		Revoked:           request.readsRevoked(),
		MisMatched:        true,
		MinVersion:        request.MinVersion,
		MaxVersion:        request.MaxVersion,
		Ciphers:           request.CipherSuites,
		WildcardCertCheck: true,
		Retries:           request.options.Options.Retries,
		Timeout:           request.options.Options.Timeout,
		Fastdialer:        client,
		ClientHello:       true,
		ServerHello:       true,
		DisplayDns:        true,
		TlsVersionsEnum:   request.TLSVersionsEnum,
		TlsCiphersEnum:    request.TLSCiphersEnum,
		TLsCipherLevel:    request.TLSCipherTypes,
	}

	proxied := options.Options.AliveHttpProxy != "" || options.Options.AliveSocksProxy != ""
	if proxied && request.ScanMode == "auto" {
		// auto mode would also try openssl, whose s_client dials the target
		// directly and bypasses -proxy, so use the Go TLS backends only
		fallbackOptions := *tlsxOptions
		fallbackOptions.ScanMode = "ztls"
		tlsxOptions.ScanMode = "ctls"
		fallbackService, err := tlsx.New(&fallbackOptions)
		if err != nil {
			return errkit.Wrap(err, "could not create tlsx service")
		}
		request.tlsxFallback = fallbackService
	}

	tlsxService, err := tlsx.New(tlsxOptions)
	if err != nil {
		return errkit.Wrap(err, "could not create tlsx service")
	}
	request.tlsx = tlsxService

	if len(request.Matchers) > 0 || len(request.Extractors) > 0 {
		compiled := &request.Operators
		compiled.ExcludeMatchers = options.ExcludeMatchers
		compiled.TemplateID = options.TemplateID
		if err := compiled.Compile(); err != nil {
			return errkit.Newf("could not compile operators got %v", err)
		}
		// llm operators only evaluate once they hold the scan's client; without
		// it every llm path returns a negative result instead of an error.
		protocols.BindLLMOperators(compiled, options)
		request.CompiledOperators = compiled
	}
	return nil
}

// readsRevoked reports whether the template may read the revoked field. Filling
// it downloads and parses the CRL of every certificate, and some CA CRLs are
// hundreds of MB, so it is only filled when something can read it: an operator
// of this request (see operatorsReadRevoked), a revoked or response placeholder
// in the template info (filled from the event for each finding), or a later
// request of a multi-protocol or flow template.
func (request *Request) readsRevoked() bool {
	if request.options != nil && (request.options.IsMultiProtocol || request.options.Flow != "" ||
		slices.ContainsFunc(request.options.TemplateInfo.PlaceholderFields(), func(field model.TextField) bool {
			return field.HasPlaceholders() && (mentionsRevoked([]string{*field.Value}) || matchers.MentionsResponse([]string{*field.Value}))
		})) {
		return true
	}
	return request.operatorsReadRevoked()
}

// operatorsReadRevoked reports whether a matcher or extractor of the request can
// see the revoked field: it names it, or it reads the whole JSON response, which
// carries the field. Only dsl operators on other fields and json queries of
// other fields leave it out. A non-dsl matcher without a part is compiled to
// read "body", which ssl events do not have, so it cannot see the field.
func (request *Request) operatorsReadRevoked() bool {
	for _, matcher := range request.Matchers {
		if mentionsRevoked(append([]string{matcher.Part, matcher.Prompt}, slices.Concat(matcher.DSL, matcher.Words, matcher.Regex, matcher.Binary, matcher.XPath)...)) ||
			len(matcher.Inputs) > 0 || matcher.NeedsResponse() {
			return true
		}
	}
	for _, extractor := range request.Extractors {
		if mentionsRevoked(append([]string{extractor.Part}, slices.Concat(extractor.DSL, extractor.Regex, extractor.KVal, extractor.JSON, extractor.XPath)...)) {
			return true
		}
		switch extractor.GetType() {
		case extractors.JSONExtractor:
			if readsWholeResponse(extractor.Part) && !allFieldQueries(extractor.JSON) {
				return true
			}
		case extractors.DSLExtractor, extractors.KValExtractor:
			if extractor.NeedsResponse() {
				return true
			}
		default:
			if extractor.NeedsResponse() || readsWholeResponse(extractor.Part) {
				return true
			}
		}
	}
	return false
}

func mentionsRevoked(values []string) bool {
	return slices.ContainsFunc(values, func(value string) bool {
		return strings.Contains(strings.ToLower(value), "revoked")
	})
}

// readsWholeResponse reports whether an operator part is the JSON response.
func readsWholeResponse(part string) bool {
	return part == "" || matchers.IsResponseVar(part)
}

// fieldQuery matches a json query that is only a path of named fields and
// indexes, such as .issuer_org[0]; anything else, such as `.a // .`, may return
// the whole object.
var fieldQuery = regexp.MustCompile(`^\s*(\.[A-Za-z_][A-Za-z0-9_]*(\[\d*\])*)+\s*$`)

func allFieldQueries(queries []string) bool {
	for _, query := range queries {
		if !fieldQuery.MatchString(query) {
			return false
		}
	}
	return true
}

// Options returns executer options for http request
func (r *Request) Options() *protocols.ExecutorOptions {
	return r.options
}

// Requests returns the total number of requests the rule will perform
func (request *Request) Requests() int {
	return 1
}

// GetID returns the ID for the request if any.
func (request *Request) GetID() string {
	return request.ID
}

// allowedAddress returns the first address of host that the network policy allows.
func (request *Request) allowedAddress(host string) (string, error) {
	dnsData, err := request.dialer.GetDNSData(host)
	if err != nil {
		return "", err
	}
	addresses := append(append([]string{}, dnsData.A...), dnsData.AAAA...)
	for _, address := range addresses {
		if protocolstate.IsHostAllowed(request.options.Options.ExecutionId, address) {
			return address, nil
		}
	}
	return "", protocolstate.ErrHostDenied.Msgf(host)
}

// connect grabs the tls response, retrying with the fallback backend when one
// is configured, and stops waiting as soon as ctx is done.
//
// tlsx takes no context, so a handshake already in flight cannot be aborted from
// here: it ends at the deadline tlsx sets on the connection. Running it on its own
// goroutine means a cancelled scan returns at once instead of waiting that
// deadline out, which with cipher enumeration is one deadline per cipher. An
// attempt the cancel abandons is registered with the dialer it uses, so closing
// the engine waits for it instead of closing the dialer under it.
func (request *Request) connect(ctx context.Context, host, ip, port string) (*clients.Response, error) {
	type attempt struct {
		response *clients.Response
		err      error
	}

	// Buffered, so an attempt that is abandoned on cancel still exits when it
	// finishes rather than blocking on the send.
	done := make(chan attempt, 1)
	go func() {
		response, err := request.connectWithFallback(ctx, host, ip, port)
		done <- attempt{response: response, err: err}
	}()

	select {
	case result := <-done:
		return result.response, result.err
	case <-ctx.Done():
		// Only the attempt this cancel abandons outlives the request, so only
		// it holds up closing the dialer. A connect the request waits for ends
		// with it.
		finish, tracked := protocolstate.TrackDialerAttempt(request.options.Options.ExecutionId)
		if tracked {
			go func() {
				<-done
				finish()
			}()
		}
		return nil, ctx.Err()
	}
}

// connectWithFallback runs the handshake on the configured backend and retries it
// on the fallback backend when one is configured.
func (request *Request) connectWithFallback(ctx context.Context, host, ip, port string) (*clients.Response, error) {
	response, err := request.tlsx.Connect(host, ip, port)
	if err == nil || request.tlsxFallback == nil {
		return response, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	fallbackResponse, fallbackErr := request.tlsxFallback.Connect(host, ip, port)
	if fallbackErr != nil {
		return nil, fmt.Errorf("%w; fallback: %w", err, fallbackErr)
	}
	return fallbackResponse, nil
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(input *contextargs.Context, dynamicValues, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	hostPort := input.MetaInput.Input
	hostname, port, _ := net.SplitHostPort(hostPort)

	requestOptions := request.options
	payloadValues := generators.BuildPayloadFromOptions(request.options.Options)
	maps.Copy(payloadValues, dynamicValues)

	payloadValues["Hostname"] = hostPort
	payloadValues["Host"] = hostname
	payloadValues["Port"] = port

	hostnameVariables := protocolutils.GenerateDNSVariables(hostname)
	// add template context variables to varMap
	scope := request.options.NewVariablesScope(payloadValues, hostnameVariables, previous)
	if request.options.HasTemplateCtx(input.MetaInput) {
		request.options.AddTemplateCtxToVariablesScope(input.MetaInput, scope)
	}
	if request.options.Flow != "" {
		scope.AddData(dynamicValues)
		request.options.AddTemplateVariablesToVariablesScope(input.MetaInput, scope)
	}

	scope.AddData(request.options.Constants)
	variablesMap := request.options.Variables.EvaluateScope(scope).Values
	payloadValues = generators.MergeMaps(variablesMap, payloadValues, previous)
	if request.options.HasTemplateCtx(input.MetaInput) {
		payloadValues = generators.MergeMaps(payloadValues, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}
	if request.options.Flow != "" {
		payloadValues = generators.MergeMaps(payloadValues, dynamicValues, variablesMap)
	}
	payloadValues = generators.MergeMaps(payloadValues, request.options.Constants)

	if vardump.EnableVarDump {
		gologger.Debug().Msgf("SSL Protocol request variables: %s\n", vardump.DumpVariables(payloadValues))
	}

	result, dataErr := render.Render(render.Input{EvalContext: request.options.EvalContext(), Text: request.Address, Values: payloadValues})
	if dataErr != nil {
		requestOptions.Output.Request(requestOptions.TemplateID, input.MetaInput.Input, request.Type().String(), dataErr)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return errors.Wrap(dataErr, "could not evaluate template expressions")
	}

	addressToDial := result.Text

	if err := protocolstate.ValidateDialAddress(addressToDial); err != nil {
		requestOptions.Output.Request(requestOptions.TemplateID, input.MetaInput.Input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)
		return err
	}

	if request.isUnresponsiveAddress(input, addressToDial) {
		return hosterrorscache.ErrUnresponsiveHost
	}

	host, port, err := net.SplitHostPort(addressToDial)
	if err != nil {
		return errkit.Wrap(err, "could not split input host port")
	}

	var hostIp string
	if input.MetaInput.CustomIP != "" {
		hostIp = input.MetaInput.CustomIP
	} else {
		hostIp = host
	}
	if !iputil.IsIP(hostIp) {
		// The openssl scan mode runs the openssl binary, which resolves a host
		// name again by itself, so it gets an address the policy allows.
		address, err := request.allowedAddress(hostIp)
		if err != nil {
			requestOptions.Output.Request(requestOptions.TemplateID, input.MetaInput.Input, request.Type().String(), err)
			requestOptions.Progress.IncrementFailedRequestsBy(1)
			return errkit.Wrap(err, "could not resolve host")
		}
		hostIp = address
	} else if !protocolstate.IsHostAllowed(request.options.Options.ExecutionId, hostIp) {
		// A custom dialer can allow an address that the execution policy denies.
		err := protocolstate.ErrHostDenied.Msgf(hostIp)
		requestOptions.Output.Request(requestOptions.TemplateID, input.MetaInput.Input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)
		return err
	}

	if err := request.options.HostBackoffWait(input.Context(), addressToDial); err != nil {
		return err
	}
	if err := request.options.RateLimitTakeContext(input.Context(), addressToDial); err != nil {
		if ctxErr := input.Context().Err(); ctxErr != nil {
			return errors.Wrap(ctxErr, "ssl scan canceled")
		}
		requestOptions.Output.Request(requestOptions.TemplateID, input.MetaInput.Input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)
		return errkit.Wrap(err, "could not take rate limit")
	}

	ticket, admitErr := request.options.StreamLimit.Acquire(input.Context(), addressToDial)
	if admitErr != nil {
		return errkit.Wrap(admitErr, "could not admit request")
	}
	var dialErr error
	// dialed reports that the connect below actually ran: a request skipped
	// before it says nothing about the endpoint.
	var dialed bool
	defer func() {
		ticket.Release(hostlimit.Outcome{Overload: hostlimit.IsOverload(dialErr), Refused: hostlimit.IsRefused(dialErr), Answered: dialed && dialErr == nil})
	}()
	if request.isUnresponsiveAddress(input, addressToDial) {
		return hosterrorscache.ErrUnresponsiveHost
	}
	if ctxErr := input.Context().Err(); ctxErr != nil {
		// A cancel ends the scan. It is not a failure of this host, and every
		// request after it would report the same one.
		return errors.Wrap(ctxErr, "ssl scan canceled")
	}

	timeStart := time.Now()
	dialed = true
	response, err := request.connect(input.Context(), host, hostIp, port)
	dialErr = err
	duration := time.Since(timeStart)
	if err != nil {
		if ctxErr := input.Context().Err(); ctxErr != nil {
			// The connect stopped because the scan was cancelled, not because the
			// host failed, so it is not observed against the host.
			return errors.Wrap(ctxErr, "ssl scan canceled")
		}
		request.options.HostBackoffObserveDial(addressToDial, err)
		requestOptions.Output.Request(requestOptions.TemplateID, input.MetaInput.Input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)
		if !requesterr.Cancelled(err) && request.CompiledOperators != nil && request.CompiledOperators.HasErrorMatchers() {
			data := make(map[string]interface{})
			maps.Copy(data, payloadValues)
			data["type"] = request.Type().String()
			data["host"] = input.MetaInput.Input
			data["matched"] = addressToDial
			data["duration"] = duration.Seconds()
			data["template-path"] = requestOptions.TemplatePath
			data["template-id"] = requestOptions.TemplateID
			data["template-info"] = requestOptions.TemplateInfo
			if input.MetaInput.CustomIP != "" {
				data["ip"] = hostIp
			}
			requesterr.Annotate(data, err, duration)
			event := eventcreator.CreateEvent(request, data, requestOptions.Options.Debug || requestOptions.Options.DebugResponse)
			callback(event)
		}
		return errkit.Wrap(err, "could not connect to server")
	}
	request.options.HostBackoffObserveDial(addressToDial, nil)

	requestOptions.Output.Request(requestOptions.TemplateID, hostPort, request.Type().String(), err)
	requestOptions.Progress.IncrementRequests()
	gologger.Verbose().Msgf("[%s] Sent SSL request to %s", request.options.TemplateID, hostPort)

	if requestOptions.Options.Debug || requestOptions.Options.DebugRequests || requestOptions.Options.StoreResponse {
		msg := fmt.Sprintf("[%s] Dumped SSL request for %s", requestOptions.TemplateID, input.MetaInput.Input)
		if requestOptions.Options.Debug || requestOptions.Options.DebugRequests {
			gologger.Debug().Str("address", input.MetaInput.Input).Msg(msg)
		}
		if requestOptions.Options.StoreResponse {
			request.options.Output.WriteStoreDebugData(input.MetaInput.Input, request.options.TemplateID, request.Type().String(), msg)
		}
	}

	jsonData, _ := json.Marshal(response)
	jsonDataString := string(jsonData)

	data := make(map[string]interface{})
	maps.Copy(data, payloadValues)
	data["type"] = request.Type().String()
	data["response"] = jsonDataString
	data["host"] = input.MetaInput.Input
	data["matched"] = addressToDial
	data["duration"] = duration.Seconds()
	if input.MetaInput.CustomIP != "" {
		data["ip"] = hostIp
	} else {
		data["ip"] = request.dialer.GetDialedIP(hostname)
	}
	data["Port"] = port
	data["template-path"] = requestOptions.TemplatePath
	data["template-id"] = requestOptions.TemplateID
	data["template-info"] = requestOptions.TemplateInfo
	request.options.AddTemplateVar(input.MetaInput, request.Type(), request.ID, "duration", data["duration"])

	// if response is not struct compatible, error out
	if !structs.IsStruct(response) {
		return errkit.Newf("response cannot be parsed into a struct: %v", response)
	}

	// Convert response to key value pairs and first cert chain item as well
	responseParsed := structs.New(response)
	for _, f := range responseParsed.Fields() {
		if !f.IsExported() {
			// if field is not exported f.IsZero() , f.Value() will panic
			continue
		}
		tag := protocolutils.CleanStructFieldJSONTag(f.Tag("json"))
		if tag == "" || f.IsZero() {
			continue
		}
		request.options.AddTemplateVar(input.MetaInput, request.Type(), request.ID, tag, f.Value())
		data[tag] = f.Value()
	}

	// if certificate response is not struct compatible, error out
	if !structs.IsStruct(response.CertificateResponse) {
		return errkit.Newf("certificate response cannot be parsed into a struct: %v", response.CertificateResponse)
	}

	responseParsed = structs.New(response.CertificateResponse)
	for _, f := range responseParsed.Fields() {
		if !f.IsExported() {
			// if field is not exported f.IsZero() , f.Value() will panic
			continue
		}
		tag := protocolutils.CleanStructFieldJSONTag(f.Tag("json"))
		if tag == "" || f.IsZero() {
			continue
		}
		request.options.AddTemplateVar(input.MetaInput, request.Type(), request.ID, tag, f.Value())
		data[tag] = f.Value()
	}

	// add response fields ^ to template context and merge templatectx variables to output event
	if request.options.HasTemplateCtx(input.MetaInput) {
		data = generators.MergeMaps(data, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}
	event := eventcreator.CreateEvent(request, data, requestOptions.Options.Debug || requestOptions.Options.DebugResponse)
	if requestOptions.Options.Debug || requestOptions.Options.DebugResponse || requestOptions.Options.StoreResponse {
		msg := fmt.Sprintf("[%s] Dumped SSL response for %s", requestOptions.TemplateID, input.MetaInput.Input)
		if requestOptions.Options.Debug || requestOptions.Options.DebugResponse {
			gologger.Debug().Msg(msg)
			gologger.Print().Msgf("%s", responsehighlighter.Highlight(event.OperatorsResult, jsonDataString, requestOptions.Options.NoColor, false))
		}
		if requestOptions.Options.StoreResponse {
			request.options.Output.WriteStoreDebugData(input.MetaInput.Input, request.options.TemplateID, request.Type().String(), fmt.Sprintf("%s\n%s", msg, jsonDataString))
		}
	}
	callback(event)
	return nil
}

// RequestPartDefinitions contains a mapping of request part definitions and their
// description. Multiple definitions are separated by commas.
// Definitions not having a name (generated on runtime) are prefixed & suffixed by <>.
var RequestPartDefinitions = map[string]string{
	"template-id":      "ID of the template executed",
	"template-info":    "Info Block of the template executed",
	"template-path":    "Path of the template executed",
	"host":             "Host is the input to the template",
	"port":             "Port is the port of the host",
	"matched":          "Matched is the input which was matched upon",
	"type":             "Type is the type of request made",
	"timestamp":        "Timestamp is the time when the request was made",
	"duration":         "Protocol operation duration in seconds",
	"response":         "JSON SSL protocol handshake details",
	"cipher":           "Cipher is the encryption algorithm used",
	"domains":          "Domains are the list of domain names in the certificate",
	"fingerprint_hash": "Fingerprint hash is the unique identifier of the certificate",
	"ip":               "IP is the IP address of the server",
	"issuer_cn":        "Issuer CN is the common name of the certificate issuer",
	"issuer_dn":        "Issuer DN is the distinguished name of the certificate issuer",
	"issuer_org":       "Issuer organization is the organization of the certificate issuer",
	"key_exchange":     "Key exchange is the TLS key exchange group negotiated in the handshake",
	"not_after":        "Timestamp after which the remote cert expires",
	"not_before":       "Timestamp before which the certificate is not valid",
	"probe_status":     "Probe status indicates if the probe was successful",
	"serial":           "Serial is the serial number of the certificate",
	"sni":              "SNI is the server name indication used in the handshake",
	"subject_an":       "Subject AN is the list of subject alternative names",
	"subject_cn":       "Subject CN is the common name of the certificate subject",
	"subject_dn":       "Subject DN is the distinguished name of the certificate subject",
	"subject_org":      "Subject organization is the organization of the certificate subject",
	"tls_connection":   "TLS connection is the type of TLS connection used",
	"tls_version":      "TLS version is the version of the TLS protocol used",
}

// Match performs matching operation for a matcher on model and returns:
// true and a list of matched snippets if the matcher type is supports it
// otherwise false and an empty string slice
func (request *Request) Match(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	return protocols.MakeDefaultMatchFuncWithExecutorOptions(data, matcher, request.options)
}

// Extract performs extracting operation for an extractor on model and returns true or false.
func (request *Request) Extract(data map[string]interface{}, matcher *extractors.Extractor) map[string]struct{} {
	return protocols.MakeDefaultExtractFuncWithExecutorOptions(data, matcher, request.options)
}

// MakeResultEvent creates a result event from internal wrapped event
func (request *Request) MakeResultEvent(wrapped *output.InternalWrappedEvent) []*output.ResultEvent {
	return protocols.MakeDefaultResultEvent(request, wrapped)
}

// GetCompiledOperators returns a list of the compiled operators
func (request *Request) GetCompiledOperators() []*operators.Operators {
	return []*operators.Operators{request.CompiledOperators}
}

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.SSLProtocol
}

func (request *Request) MakeResultEventItem(wrapped *output.InternalWrappedEvent) *output.ResultEvent {
	fields := protocolutils.GetJsonFieldsFromURL(types.ToString(wrapped.InternalEvent["host"]))
	if types.ToString(wrapped.InternalEvent["ip"]) != "" {
		fields.Ip = types.ToString(wrapped.InternalEvent["ip"])
	}
	// in case scheme is not specified , we only connect to port 443 unless custom https port was specified
	// like 8443 etc
	if fields.Port == "80" {
		fields.Port = "443"
	}
	if types.ToString(wrapped.InternalEvent["Port"]) != "" {
		fields.Port = types.ToString(wrapped.InternalEvent["Port"])
	}
	data := &output.ResultEvent{
		TemplateID:       types.ToString(wrapped.InternalEvent["template-id"]),
		TemplatePath:     types.ToString(wrapped.InternalEvent["template-path"]),
		Info:             wrapped.InternalEvent["template-info"].(model.Info),
		TemplateVerifier: request.options.TemplateVerifier,
		Type:             types.ToString(wrapped.InternalEvent["type"]),
		Host:             fields.Host,
		Port:             fields.Port,
		Matched:          types.ToString(wrapped.InternalEvent["matched"]),
		Metadata:         wrapped.OperatorsResult.PayloadValues,
		ExtractedResults: wrapped.OperatorsResult.OutputExtracts,
		Timestamp:        time.Now(),
		MatcherStatus:    true,
		IP:               fields.Ip,
		TemplateEncoded:  request.options.EncodeTemplate(),
		Error:            types.ToString(wrapped.InternalEvent["error"]),
	}
	return data
}

// UpdateOptions replaces this request's options with a new copy
func (r *Request) UpdateOptions(opts *protocols.ExecutorOptions) {
	r.Operators = protocols.CloneOperators(r.Operators)
	r.CompiledOperators = nil
	if r.options == nil {
		if opts != nil {
			r.options = opts.Copy()
		}
		return
	}
	r.options = r.options.Copy()
	r.options.ApplyNewEngineOptions(opts)
}

// isUnresponsiveAddress reports whether the host errors cache marks address,
// the one the request dials, unresponsive.
func (request *Request) isUnresponsiveAddress(input *contextargs.Context, address string) bool {
	if request.CompiledOperators != nil && request.CompiledOperators.HasErrorMatchers() {
		return false
	}
	if request.options.HostErrorsCache == nil {
		return false
	}

	target := input.Clone()
	target.MetaInput.Input = address

	return request.options.HostErrorsCache.Check(request.options.ProtocolType.String(), target)
}
