package websocket

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/pkg/errors"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/network/networkclientpool"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	urlutil "github.com/projectdiscovery/utils/url"
)

// Request is a request for the Websocket protocol
type Request struct {
	// Operators for the current request go here.
	operators.Operators `yaml:",inline,omitempty" json:",inline,omitempty"`
	CompiledOperators   *operators.Operators `yaml:"-" json:"-"`

	// ID is the optional id of the request
	ID string `yaml:"id,omitempty" json:"id,omitempty" jsonschema:"title=id of the request,description=ID of the network request"`
	// description: |
	//   Address contains address for the request
	Address string `yaml:"address,omitempty" json:"address,omitempty" jsonschema:"title=address for the websocket request,description=Address contains address for the request"`
	// description: |
	//   Inputs contains inputs for the websocket protocol
	Inputs []*Input `yaml:"inputs,omitempty" json:"inputs,omitempty" jsonschema:"title=inputs for the websocket request,description=Inputs contains any input/output for the current request"`
	// description: |
	//   Headers contains headers for the request.
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" jsonschema:"title=headers contains the request headers,description=Headers contains headers for the request"`

	// description: |
	//   Attack is the type of payload combinations to perform.
	//
	//   Sniper is each payload once, pitchfork combines multiple payload sets and clusterbomb generates
	//   permutations and combinations for all payloads.
	AttackType generators.AttackTypeHolder `yaml:"attack,omitempty" json:"attack,omitempty" jsonschema:"title=attack is the payload combination,description=Attack is the type of payload combinations to perform,enum=sniper,enum=pitchfork,enum=clusterbomb"`
	// description: |
	//   Payloads contains any payloads for the current request.
	//
	//   Payloads support both key-values combinations where a list
	//   of payloads is provided, or optionally a single file can also
	//   be provided as payload which will be read on run-time.
	Payloads map[string]interface{} `yaml:"payloads,omitempty" json:"payloads,omitempty" jsonschema:"title=payloads for the websocket request,description=Payloads contains any payloads for the current request"`

	generator *generators.PayloadGenerator

	// cache any variables that may be needed for operation.
	dialer  *fastdialer.Dialer
	options *protocols.ExecutorOptions
	// debugRedactor masks credentials in the dumps -debug prints and -svd writes.
	debugRedactor *output.Redactor
}

// Input is an input for the websocket protocol
type Input struct {
	// description: |
	//   Data is the data to send as the input.
	//
	//   It supports DSL Helper Functions as well as normal expressions.
	// examples:
	//   - value: "\"TEST\""
	//   - value: "\"hex_decode('50494e47')\""
	Data string `yaml:"data,omitempty" json:"data,omitempty" jsonschema:"title=data to send as input,description=Data is the data to send as the input"`
	// description: |
	//   Name is the optional name of the data read to provide matching on.
	// examples:
	//   - value: "\"prefix\""
	Name string `yaml:"name,omitempty" json:"name,omitempty" jsonschema:"title=optional name for data read,description=Optional name of the data read to provide matching on"`
}

const (
	parseUrlErrorMessage                   = "could not parse input url"
	evaluateTemplateExpressionErrorMessage = "could not evaluate template expressions"
)

// Compile compiles the request generators preparing any requests possible.
func (request *Request) Compile(options *protocols.ExecutorOptions) error {
	request.debugRedactor = output.NewRedactor(options.Options.Redact, options.Options.NoRedact)
	request.options = options

	client, err := networkclientpool.Get(options.Options, &networkclientpool.Configuration{
		CustomDialer: options.CheckedDialer(),
	})
	if err != nil {
		return errors.Wrap(err, "could not get network client")
	}
	request.dialer = client

	if len(request.Payloads) > 0 {
		request.generator, err = generators.New(request.Payloads, request.AttackType.Value, request.options.TemplatePath, options.Catalog, options.Options.AttackType, options.Options)
		if err != nil {
			return errors.Wrap(err, "could not parse payloads")
		}
	}

	if len(request.Matchers) > 0 || len(request.Extractors) > 0 {
		compiled := &request.Operators
		compiled.ExcludeMatchers = options.ExcludeMatchers
		compiled.TemplateID = options.TemplateID
		if err := compiled.Compile(); err != nil {
			return errors.Wrap(err, "could not compile operators")
		}
		// llm operators only evaluate once they hold the scan's client; without
		// it every llm path returns a negative result instead of an error.
		protocols.BindLLMOperators(compiled, options)
		request.CompiledOperators = compiled
	}
	return nil
}

// Requests returns the total number of requests the rule will perform
func (request *Request) Requests() int {
	if request.generator != nil {
		return request.generator.NewIterator().Total()
	}
	return 1
}

// GetID returns the ID for the request if any.
func (request *Request) GetID() string {
	return request.ID
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(input *contextargs.Context, dynamicValues, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	hostname, err := getAddress(input.MetaInput.Input)
	if err != nil {
		return err
	}

	if request.generator != nil {
		iterator := request.generator.NewIterator()

		for {
			value, ok := iterator.Value()
			if !ok {
				break
			}
			if err := request.executeRequestWithPayloads(input, hostname, dynamicValues, value, previous, callback); err != nil {
				return err
			}
		}
	} else {
		value := make(map[string]interface{})
		if err := request.executeRequestWithPayloads(input, hostname, dynamicValues, value, previous, callback); err != nil {
			return err
		}
	}
	return nil
}

// resolveDialAddress turns the rendered template address into the address that
// is dialed. A template address without a path takes the input's path, raw
// escapes included: %2F addresses a different resource than /, and the path is
// dialed as the input spelled it. A fragment is dropped: it addresses
// client-side state, never a server path.
func resolveDialAddress(rendered, inputEscapedPath string) (string, error) {
	parsedAddress, err := url.Parse(rendered)
	if err != nil {
		return "", err
	}
	if parsedAddress.Path == "" || parsedAddress.Path == "/" {
		decodedPath, unescapeErr := url.PathUnescape(inputEscapedPath)
		if unescapeErr != nil {
			// EscapedPath only returns a path it escaped or a valid RawPath, so
			// this does not happen for a parsed input; report it rather than
			// dial a path that differs from the one asked for.
			return "", unescapeErr
		}
		parsedAddress.Path = decodedPath
		parsedAddress.RawPath = inputEscapedPath
	}
	parsedAddress.Fragment = ""
	parsedAddress.RawFragment = ""
	return parsedAddress.String(), nil
}

// escapedInputVariables returns defaultVars with BaseURL and Input keeping the
// input path's escapes. urlutil.URL.String writes the decoded path, so either
// variable or a template variable built from it would otherwise lose escapes
// such as %2F, %25, %3F and %23 before the address is parsed.
func escapedInputVariables(defaultVars map[string]interface{}, parsed *urlutil.URL) map[string]interface{} {
	escapedPath := parsed.EscapedPath()
	if escapedPath == parsed.Path {
		return defaultVars
	}
	escaped := parsed.Clone()
	escaped.Path = escapedPath
	escaped.RawPath = ""
	escaped.Params = urlutil.NewOrderedParams()
	escaped.Fragment = ""
	escaped.RawFragment = ""
	escapedURL := escaped.String()
	escapedVars := maps.Clone(defaultVars)
	escapedVars[protocolutils.KnownVariables[protocolutils.BaseURL]] = escapedURL
	escapedVars[protocolutils.KnownVariables[protocolutils.Input]] = escapedURL
	return escapedVars
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) executeRequestWithPayloads(target *contextargs.Context, hostname string, flowValues, payloads, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	input := target.MetaInput.Input

	parsed, err := urlutil.ParseAbsoluteURL(input, false)
	if err != nil {
		return errors.Wrap(err, parseUrlErrorMessage)
	}
	// A fragment addresses client-side state, never a server path. It stays on
	// the stored input, but is stripped before it reaches the dial address.
	parsed.Fragment = ""
	parsed.RawFragment = ""

	defaultVars := escapedInputVariables(protocolutils.GenerateVariables(parsed, false, nil), parsed)
	optionVars := generators.BuildPayloadFromOptions(request.options.Options)
	// add templatecontext variables to varMap
	scope := request.options.NewVariablesScope(defaultVars, optionVars, payloads, previous)

	request.options.AddTemplateCtxToVariablesScope(target.MetaInput, scope)
	if request.options.Flow != "" {
		scope.AddData(flowValues, payloads)
		request.options.AddTemplateVariablesToVariablesScope(target.MetaInput, scope)
	}
	scope.AddData(request.options.Constants)

	variables := request.options.Variables.EvaluateScope(scope).Values
	payloadValues := generators.MergeMaps(variables, defaultVars, optionVars, payloads, previous)
	if request.options.HasTemplateCtx(target.MetaInput) {
		payloadValues = generators.MergeMaps(payloadValues, request.options.GetTemplateCtx(target.MetaInput).GetAll())
	}
	if request.options.Flow != "" {
		payloadValues = generators.MergeMaps(payloadValues, flowValues, variables, payloads)
	}
	payloadValues = generators.MergeMaps(payloadValues, request.options.Constants)

	requestOptions := request.options
	header, dialerHost, subprotocols, err := handshakeHeaders(request.options.Options.CustomHeaders, request.Headers, func(text string) (string, error) {
		result, dataErr := render.Render(render.Input{EvalContext: request.options.EvalContext(), Text: text, Values: payloadValues})
		if dataErr != nil {
			return "", errors.Wrap(dataErr, evaluateTemplateExpressionErrorMessage)
		}
		return result.Text, nil
	})
	if err != nil {
		requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return err
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         hostname,
		MinVersion:         tls.VersionTLS10,
	}

	if requestOptions.Options.SNI != "" {
		tlsConfig.ServerName = requestOptions.Options.SNI
	}

	// Dial reports both a refused TCP connection and a rejected HTTP upgrade.
	// Only the TCP result belongs to host backoff: an upgrade failure means
	// the port already accepted the connection.
	var dialed bool
	var dialErr error
	// rawConn is the connection the dialer opened, under the TLS layer the
	// dialer wraps around it. A cancel closes this one: closing the TLS
	// connection sends a close_notify alert first, which a peer that stopped
	// reading can hold for seconds before the read unblocks.
	var rawConn net.Conn
	websocketDialer := ws.Dialer{
		Host:      dialerHost,
		Header:    ws.HandshakeHeaderHTTP(header),
		Protocols: subprotocols,
		Timeout:   time.Duration(requestOptions.Options.Timeout) * time.Second,
		NetDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialCtx, err := request.options.CheckDialAddress(ctx, address)
			if err != nil {
				return nil, err
			}
			ctx = dialCtx
			dialed = true
			conn, err := request.dialer.Dial(ctx, network, address)
			dialErr = err
			if err == nil {
				rawConn = conn
			}
			return conn, err
		},
		TLSConfig: tlsConfig,
	}

	if vardump.EnableVarDump {
		gologger.Debug().Msgf("WebSocket Protocol request variables: %s\n", vardump.DumpVariables(payloadValues))
	}

	addressResult, dataErr := render.Render(render.Input{EvalContext: request.options.EvalContext(), Text: request.Address, Values: payloadValues})
	if dataErr != nil {
		requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), dataErr)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return errors.Wrap(dataErr, evaluateTemplateExpressionErrorMessage)
	}

	addressToDial, err := resolveDialAddress(addressResult.Text, parsed.EscapedPath())
	if err != nil {
		requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return errors.Wrap(err, parseUrlErrorMessage)
	}

	// Reject empty/zero ports in the dial URL host (e.g. ws://host:/path from
	// a portless {{Port}}) before gobwas dials TCP port 0.
	streamKey := addressToDial
	if dialURL, parseErr := url.Parse(addressToDial); parseErr == nil && dialURL.Host != "" {
		if err := protocolstate.ValidateDialAddress(dialURL.Host); err != nil {
			requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
			requestOptions.Progress.IncrementFailedRequestsBy(1)
			return err
		}
		streamKey = dialURL.Host
	}

	if err := requestOptions.HostBackoffWait(target.Context(), addressToDial); err != nil {
		return err
	}
	if err := requestOptions.RateLimitTakeContext(target.Context(), addressToDial); err != nil {
		// A canceled scan stops at admission too, not a failed request.
		if ctxErr := target.Context().Err(); ctxErr != nil {
			return errors.Wrap(ctxErr, "websocket request interrupted")
		}
		requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return errors.Wrap(err, "could not take rate limit")
	}

	ticket, admitErr := requestOptions.StreamLimit.Acquire(target.Context(), streamKey)
	if admitErr != nil {
		return errors.Wrap(admitErr, "could not admit request")
	}
	defer func() {
		ticket.Release(hostlimit.Outcome{Overload: hostlimit.IsOverload(dialErr), Refused: hostlimit.IsRefused(dialErr), Answered: dialed && dialErr == nil})
	}()

	timeStart := time.Now()
	// websocketDialer.Timeout (-timeout) bounds the whole handshake, the
	// upgrade exchange included, since gobwas/ws v1.5.0.
	conn, readBuffer, _, err := websocketDialer.Dial(target.Context(), addressToDial)
	handshakeDuration := time.Since(timeStart)
	if dialed {
		requestOptions.HostBackoffObserveDial(addressToDial, dialErr)
	}
	if err != nil {
		// The scan ending during the handshake is not a failed request.
		if ctxErr := target.Context().Err(); ctxErr != nil {
			return errors.Wrap(ctxErr, "websocket request interrupted")
		}
		requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return errors.Wrap(err, "could not connect to server")
	}

	if readBuffer != nil {
		conn = &bufferedConn{Conn: conn, reader: readBuffer}
	}
	defer func() {
		_ = conn.Close()
	}()

	// The write and read below block on the connection, which the scan context
	// cannot interrupt by itself: a canceled or expired SDK scan context would
	// otherwise wait out -timeout for every message in flight. Closing the
	// connection unblocks the pending read, and the context error is reported
	// below in place of the read error it produces.
	stopCancelWatch := context.AfterFunc(target.Context(), func() {
		// Close the transport under TLS. conn.Close sends close_notify first,
		// and a peer that stopped draining its receive side can hold that write
		// for seconds, so the pending read would return the context error only
		// after it. The alert still goes out on the normal path below.
		if rawConn != nil {
			_ = rawConn.Close()
		}
		_ = conn.Close()
	})
	defer stopCancelWatch()

	responseBuilder := &strings.Builder{}
	events, requestOutput, stepDurations, err := request.readWriteInputWebsocket(target.Context(), conn, payloadValues, input, responseBuilder)
	if err != nil {
		// A cancel or a passed scan deadline ends the exchange. The read/write
		// loop reports it as the context error without counting a failed
		// request, so it is not reported as one here either.
		if ctxErr := target.Context().Err(); ctxErr != nil {
			return errors.Wrap(ctxErr, "websocket request interrupted")
		}
		requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return errors.Wrap(err, "could not read write response")
	}

	requestOptions.Progress.IncrementRequests()

	if requestOptions.Options.Debug || requestOptions.Options.DebugRequests {
		gologger.Debug().Str("address", request.debugRedactor.Redact(input)).Msgf("[%s] Dumped Websocket request for %s", requestOptions.TemplateID, request.debugRedactor.Redact(input))
		// the frame carries whatever the template sends, so the printed copy is
		// masked; the event keeps the frame as written
		gologger.Print().Msgf("%s", request.debugRedactor.Redact(requestOutput))
	}

	requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
	gologger.Verbose().Msgf("Sent Websocket request to %s", input)

	data := make(map[string]interface{})

	data["type"] = request.Type().String()
	data["success"] = "true"
	data["request"] = requestOutput
	data["response"] = responseBuilder.String()
	data["host"] = input
	data["matched"] = addressToDial
	if target.MetaInput.CustomIP != "" {
		data["ip"] = target.MetaInput.CustomIP
	} else {
		data["ip"] = protocols.DialedIPOrRemoteAddr(request.dialer, hostname, conn, len(request.options.Options.Proxy) > 0)
	}
	if len(stepDurations) > 0 {
		addWebsocketDurationFields(data, stepDurations)
	} else {
		data["duration"] = handshakeDuration.Seconds()
	}

	// add response fields to template context and merge templatectx variables to output event
	request.options.AddTemplateVars(target.MetaInput, request.Type(), request.ID, data)
	data = generators.MergeMaps(data, request.options.GetTemplateCtx(target.MetaInput).GetAll())

	maps.Copy(data, previous)
	maps.Copy(data, events)

	event := eventcreator.CreateEventWithAdditionalOptions(request, data, requestOptions.Options.Debug || requestOptions.Options.DebugResponse, func(internalWrappedEvent *output.InternalWrappedEvent) {
		internalWrappedEvent.OperatorsResult.PayloadValues = payloadValues
	})
	dumpResponse(event, request, responseBuilder.String(), input)

	callback(event)

	return nil
}

// bufferedConn reads through the bytes gobwas/ws buffered after the 101
// response before reading from the connection again. A server can send a
// WebSocket frame right after the handshake, and those bytes belong to the
// frame reader. Writes still go straight to the connection.
type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (request *Request) readWriteInputWebsocket(ctx context.Context, conn net.Conn, payloadValues map[string]interface{}, input string, respBuilder *strings.Builder) (events map[string]interface{}, req string, durations []time.Duration, err error) {
	reqBuilder := &strings.Builder{}
	inputEvents := make(map[string]interface{})

	requestOptions := request.options
	for _, req := range request.Inputs {
		reqBuilder.Grow(len(req.Data))

		result, dataErr := render.Render(render.Input{EvalContext: request.options.EvalContext(), Text: req.Data, Values: payloadValues})
		if dataErr != nil {
			requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), dataErr)
			requestOptions.Progress.IncrementFailedRequestsBy(1)
			return nil, "", nil, errors.Wrap(dataErr, evaluateTemplateExpressionErrorMessage)
		}
		reqBuilder.WriteString(result.Text)

		// bound each write/read exchange by -timeout, so a server that
		// accepts the upgrade and then stays silent cannot hold the request open
		if timeout := time.Duration(requestOptions.Options.Timeout) * time.Second; timeout > 0 {
			_ = conn.SetDeadline(time.Now().Add(timeout))
		}

		timeStart := time.Now()
		err = wsutil.WriteClientMessage(conn, ws.OpText, []byte(result.Text))
		if err != nil {
			// A canceled scan closes the connection, so the write ends here with
			// an error that is the cancel, not a failed request.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, "", nil, errors.Wrap(ctxErr, "websocket scan canceled")
			}
			requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
			requestOptions.Progress.IncrementFailedRequestsBy(1)
			return nil, "", nil, errors.Wrap(err, "could not write request to server")
		}

		msg, opCode, err := readServerMessage(conn, maxMessageSize)
		if err != nil {
			// Same for the read: the cancel closed the connection under it, so
			// it is not a failed request.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, "", nil, errors.Wrap(ctxErr, "websocket scan canceled")
			}
			requestOptions.Output.Request(requestOptions.TemplateID, input, request.Type().String(), err)
			requestOptions.Progress.IncrementFailedRequestsBy(1)
			return nil, "", nil, errors.Wrap(err, "could not read response from server")
		}
		durations = append(durations, time.Since(timeStart))
		// Only perform matching and writes in case we receive
		// text or binary opcode from the websocket server.
		if opCode != ws.OpText && opCode != ws.OpBinary {
			continue
		}

		respBuilder.Write(msg)
		if req.Name != "" {
			bufferStr := string(msg)
			inputEvents[req.Name] = bufferStr

			// Run any internal extractors for the request here and add found values to map.
			if request.CompiledOperators != nil {
				values := request.CompiledOperators.ExecuteInternalExtractors(map[string]interface{}{req.Name: bufferStr}, request.Extract)
				maps.Copy(inputEvents, values)
			}
		}
	}
	return inputEvents, reqBuilder.String(), durations, nil
}

// maxMessageSize bounds one data message received from the server, whatever the
// number of frames it comes in. The target chooses the length, and the whole
// message is held in memory, so a hostile server could otherwise exhaust it.
// It matches the 10MB limit on an HTTP response body.
var maxMessageSize int64 = 10 * 1024 * 1024

// readServerMessage reads the next text or binary message from conn like
// wsutil.ReadServerData, which has no size limit, and fails on a message above
// limit bytes without reading the rest of it. Control frames are handled as
// wsutil.ReadServerData does.
func readServerMessage(conn net.Conn, limit int64) ([]byte, ws.OpCode, error) {
	controlHandler := wsutil.ControlFrameHandler(conn, ws.StateClientSide)
	reader := wsutil.Reader{
		Source:         conn,
		State:          ws.StateClientSide,
		CheckUTF8:      true,
		OnIntermediate: controlHandler,
	}
	for {
		header, err := reader.NextFrame()
		if err != nil {
			return nil, 0, err
		}
		if header.OpCode.IsControl() {
			if err := controlHandler(header, &reader); err != nil {
				return nil, 0, err
			}
			continue
		}
		if header.OpCode&(ws.OpText|ws.OpBinary) == 0 {
			if err := reader.Discard(); err != nil {
				return nil, 0, err
			}
			continue
		}
		if header.Length > limit {
			return nil, 0, fmt.Errorf("websocket message is larger than %d bytes", limit)
		}

		message, err := io.ReadAll(io.LimitReader(&reader, limit+1))
		if err != nil {
			return nil, 0, err
		}
		if int64(len(message)) > limit {
			return nil, 0, fmt.Errorf("websocket message is larger than %d bytes", limit)
		}

		return message, header.OpCode, nil
	}
}

func addWebsocketDurationFields(event map[string]interface{}, durations []time.Duration) {
	for i, duration := range durations {
		seconds := duration.Seconds()
		event["duration_"+strconv.Itoa(i+1)] = seconds
		event["duration"] = seconds
	}
}

// getAddress returns the address of the host to make request to
// hostHeaderKey returns the template header key that carries the Host value,
// matching its name case-insensitively like HTTP does. The exact "Host"
// spelling wins; among other spellings the lowest key in byte order is used,
// so the choice does not depend on map iteration order. It returns "" when no
// Host header is set.
func hostHeaderKey(headers map[string]string) string {
	if _, ok := headers["Host"]; ok {
		return "Host"
	}
	found := ""
	for k := range headers {
		if strings.EqualFold(k, "Host") && (found == "" || k < found) {
			found = k
		}
	}
	return found
}

func getAddress(toTest string) (string, error) {
	parsed, err := url.Parse(toTest)
	if err != nil {
		return "", errors.Wrap(err, parseUrlErrorMessage)
	}
	scheme := strings.ToLower(parsed.Scheme)

	if scheme != "ws" && scheme != "wss" {
		return "", fmt.Errorf("invalid url scheme provided: %s", scheme)
	}
	if parsed != nil && parsed.Host != "" {
		// The bare hostname: the result feeds tls.Config.ServerName, where a
		// "host:port" value is written into the SNI extension verbatim, and
		// dialer.GetDialedIP, whose history is keyed without the port.
		return parsed.Hostname(), nil
	}
	return "", nil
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

// RequestPartDefinitions contains a mapping of request part definitions and their
// description. Multiple definitions are separated by commas.
// Definitions not having a name (generated on runtime) are prefixed & suffixed by <>.
var RequestPartDefinitions = map[string]string{
	"type":     "Type is the type of request made",
	"success":  "Success specifies whether websocket connection was successful",
	"request":  "Websocket request made to the server",
	"duration": "Latest measured operation duration in seconds",
	"response": "Websocket response received from the server",
	"host":     "Host is the input to the template",
	"matched":  "Matched is the input which was matched upon",
}

func (request *Request) MakeResultEventItem(wrapped *output.InternalWrappedEvent) *output.ResultEvent {
	fields := protocolutils.GetJsonFieldsFromURL(types.ToString(wrapped.InternalEvent["host"]))
	if types.ToString(wrapped.InternalEvent["ip"]) != "" {
		fields.Ip = types.ToString(wrapped.InternalEvent["ip"])
	}
	data := &output.ResultEvent{
		TemplateID:       types.ToString(request.options.TemplateID),
		TemplatePath:     types.ToString(request.options.TemplatePath),
		Info:             request.options.TemplateInfo,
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
		Request:          types.ToString(wrapped.InternalEvent["request"]),
		Response:         types.ToString(wrapped.InternalEvent["response"]),
		TemplateEncoded:  request.options.EncodeTemplate(),
		Error:            types.ToString(wrapped.InternalEvent["error"]),
	}
	return data
}

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.WebsocketProtocol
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

// dumpResponse prints the frame the server sent. The copy that leaves the
// process is masked, because a frame can echo a token back; the event keeps the
// frame as received.
func dumpResponse(event *output.InternalWrappedEvent, request *Request, response, input string) {
	if !request.options.Options.Debug && !request.options.Options.DebugResponse {
		return
	}
	display := request.debugRedactor.Redact(response)
	gologger.Debug().Msgf("[%s] Dumped Websocket response for %s", request.options.TemplateID, request.debugRedactor.Redact(input))
	gologger.Print().Msgf("%s", responsehighlighter.Highlight(event.OperatorsResult, display, request.options.Options.NoColor, false))
}
