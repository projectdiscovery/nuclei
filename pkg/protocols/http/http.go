package http

import (
	"bytes"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
	"github.com/pkg/errors"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/cmdi"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/cors"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/crlf"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/hostheader"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/lfi"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/redirect"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/sqli"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/ssrf"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/ssti"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/time"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers/xss"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/raw" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/network/networkclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/schema"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/projectdiscovery/rawhttp"
	fileutil "github.com/projectdiscovery/utils/file"
)

// Request contains a http request to be made from a template
type Request struct {
	// Operators for the current request go here.
	operators.Operators `yaml:",inline" json:",inline"`
	// description: |
	//   Path contains the path/s for the HTTP requests. It supports variables
	//   as placeholders.
	// examples:
	//   - name: Some example path values
	//     value: >
	//       []string{"{{BaseURL}}", "{{BaseURL}}/+CSCOU+/../+CSCOE+/files/file_list.json?path=/sessions"}
	Path []string `yaml:"path,omitempty" json:"path,omitempty" jsonschema:"title=path(s) for the http request,description=Path(s) to send http requests to"`
	// description: |
	//   Raw contains HTTP Requests in Raw format.
	// examples:
	//   - name: Some example raw requests
	//     value: |
	//       []string{"GET /etc/passwd HTTP/1.1\nHost:\nContent-Length: 4", "POST /.%0d./.%0d./.%0d./.%0d./bin/sh HTTP/1.1\nHost: {{Hostname}}\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:71.0) Gecko/20100101 Firefox/71.0\nContent-Length: 1\nConnection: close\n\necho\necho\ncat /etc/passwd 2>&1"}
	Raw []string `yaml:"raw,omitempty" json:"raw,omitempty" jsonschema:"http requests in raw format,description=HTTP Requests in Raw Format"`
	// ID is the optional id of the request
	ID string `yaml:"id,omitempty" json:"id,omitempty" jsonschema:"title=id for the http request,description=ID for the HTTP Request"`
	// description: |
	//  Name is the optional name of the request.
	//
	//  If a name is specified, all the named request in a template can be matched upon
	//  in a combined manner allowing multi-request based matchers.
	Name string `yaml:"name,omitempty" json:"name,omitempty" jsonschema:"title=name for the http request,description=Optional name for the HTTP Request"`
	// description: |
	//   Attack is the type of payload combinations to perform.
	//
	//   batteringram is inserts the same payload into all defined payload positions at once, pitchfork combines multiple payload sets and clusterbomb generates
	//   permutations and combinations for all payloads.
	// values:
	//   - "batteringram"
	//   - "pitchfork"
	//   - "clusterbomb"
	AttackType generators.AttackTypeHolder `yaml:"attack,omitempty" json:"attack,omitempty" jsonschema:"title=attack is the payload combination,description=Attack is the type of payload combinations to perform,enum=batteringram,enum=pitchfork,enum=clusterbomb"`
	// description: |
	//   Method is the HTTP Request Method.
	Method HTTPMethodTypeHolder `yaml:"method,omitempty" json:"method,omitempty" jsonschema:"title=method is the http request method,description=Method is the HTTP Request Method,enum=GET,enum=HEAD,enum=POST,enum=PUT,enum=DELETE,enum=CONNECT,enum=OPTIONS,enum=TRACE,enum=PATCH,enum=PURGE"`
	// description: |
	//   Body is an optional parameter which contains HTTP Request body.
	// examples:
	//   - name: Same Body for a Login POST request
	//     value: "\"username=test&password=test\""
	Body string `yaml:"body,omitempty" json:"body,omitempty" jsonschema:"title=body is the http request body,description=Body is an optional parameter which contains HTTP Request body"`
	// description: |
	//   Payloads contains any payloads for the current request.
	//
	//   Payloads support both key-values combinations where a list
	//   of payloads is provided, or optionally a single file can also
	//   be provided as payload which will be read on run-time.
	Payloads map[string]interface{} `yaml:"payloads,omitempty" json:"payloads,omitempty" jsonschema:"title=payloads for the http request,description=Payloads contains any payloads for the current request"`

	// description: |
	//   Headers contains HTTP Headers to send with the request.
	// examples:
	//   - value: |
	//       map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "1", "Any-Header": "Any-Value"}
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" jsonschema:"title=headers to send with the http request,description=Headers contains HTTP Headers to send with the request"`
	// description: |
	//   RaceCount is the number of times to send a request in Race Condition Attack.
	// examples:
	//   - name: Send a request 5 times
	//     value: "5"
	RaceNumberRequests int `yaml:"race_count,omitempty" json:"race_count,omitempty" jsonschema:"title=number of times to repeat request in race condition,description=Number of times to send a request in Race Condition Attack"`
	// description: |
	//   MaxRedirects is the maximum number of redirects that should be followed.
	// examples:
	//   - name: Follow up to 5 redirects
	//     value: "5"
	MaxRedirects int `yaml:"max-redirects,omitempty" json:"max-redirects,omitempty" jsonschema:"title=maximum number of redirects to follow,description=Maximum number of redirects that should be followed"`
	// description: |
	//   PipelineConcurrentConnections is number of connections to create during pipelining.
	// examples:
	//   - name: Create 40 concurrent connections
	//     value: 40
	PipelineConcurrentConnections int `yaml:"pipeline-concurrent-connections,omitempty" json:"pipeline-concurrent-connections,omitempty" jsonschema:"title=number of pipelining connections,description=Number of connections to create during pipelining"`
	// description: |
	//   PipelineRequestsPerConnection is number of requests to send per connection when pipelining.
	// examples:
	//   - name: Send 100 requests per pipeline connection
	//     value: 100
	PipelineRequestsPerConnection int `yaml:"pipeline-requests-per-connection,omitempty" json:"pipeline-requests-per-connection,omitempty" jsonschema:"title=number of requests to send per pipelining connections,description=Number of requests to send per connection when pipelining"`
	// description: |
	//   Threads specifies number of threads to use sending requests. This enables Connection Pooling.
	//
	//   Connection: Close attribute must not be used in request while using threads flag, otherwise
	//   pooling will fail and engine will continue to close connections after requests.
	// examples:
	//   - name: Send requests using 10 concurrent threads
	//     value: 10
	Threads        int `yaml:"threads,omitempty" json:"threads,omitempty" jsonschema:"title=threads for sending requests,description=Threads specifies number of threads to use sending requests. This enables Connection Pooling"`
	PayloadThreads int `yaml:"payload-threads,omitempty" json:"payload-threads,omitempty" jsonschema:"title=dependent payload concurrency,description=Opt-in concurrency across independent payload groups while preserving request order inside each group"`
	// description: |
	//   MaxSize is the maximum size of http response body to read in bytes.
	// examples:
	//   - name: Read max 2048 bytes of the response
	//     value: 2048
	MaxSize int `yaml:"max-size,omitempty" json:"max-size,omitempty" jsonschema:"title=maximum http response body size,description=Maximum size of http response body to read in bytes"`

	// Fuzzing describes schema to fuzz http requests
	Fuzzing []*fuzz.Rule `yaml:"fuzzing,omitempty" json:"fuzzing,omitempty" jsonschema:"title=fuzzin rules for http fuzzing,description=Fuzzing describes rule schema to fuzz http requests"`
	// description: |
	//   Analyzer is an analyzer to use for matching the response.
	Analyzer *analyzers.AnalyzerTemplate `yaml:"analyzer,omitempty" json:"analyzer,omitempty" jsonschema:"title=analyzer for http request,description=Analyzer for HTTP Request"`

	CompiledOperators *operators.Operators `yaml:"-" json:"-"`

	options                 *protocols.ExecutorOptions
	connConfiguration       *httpclientpool.Configuration
	totalRequests           int
	customHeaders           map[string]string
	generator               *generators.PayloadGenerator // optional, only enabled when using payloads
	dependentPayloadThreads int
	rawhttpClient           *rawhttp.Client
	replayClient            *http.Client // set when -replay-proxy is given
	dialer                  *fastdialer.Dialer
	bodySize                *bodySizeEstimate
	// sharesResponse lets other templates reuse a response this request gets,
	// and this request reuse theirs (see httpclientpool.WithSharedResponse)
	sharesResponse bool
	// readsDuration reports whether the request's operators or flow read
	// request duration, preventing response sharing and clustering
	readsDuration bool
	// readsRawResponse keeps the response bytes as received, before content
	// decoding, for the raw_body and raw_response parts
	readsRawResponse bool
	// maySendElsewhere is set by Compile, see MaySendElsewhere
	maySendElsewhere bool

	// description: |
	//   SelfContained specifies if the request is self-contained.
	SelfContained bool `yaml:"self-contained,omitempty" json:"self-contained,omitempty"`

	// description: |
	//   Signature is the request signature method
	// values:
	//   - "AWS"
	Signature SignatureTypeHolder `yaml:"signature,omitempty" json:"signature,omitempty" jsonschema:"title=signature is the http request signature method,description=Signature is the HTTP Request signature Method,enum=AWS"`

	// connectionReusePolicy stores the analyzed connection reuse policy
	// This is set during Compile() based on template analysis
	connectionReusePolicy ConnectionReusePolicy `yaml:"-" json:"-"`
	// requireFullResponse is set for a clustered request when a sibling template
	// reads the full response. Those operators are not on this request.
	requireFullResponse bool `yaml:"-" json:"-"`

	// description: |
	//   SkipSecretFile skips the authentication or authorization configured in the secret file.
	SkipSecretFile bool `yaml:"skip-secret-file,omitempty" json:"skip-secret-file,omitempty" jsonschema:"title=bypass secret file,description=Skips the authentication or authorization configured in the secret file"`

	// description: |
	//   CookieReuse is an optional setting that enables cookie reuse for
	//   all requests defined in raw section.
	// Deprecated: This is default now. Use disable-cookie to disable cookie reuse. cookie-reuse will be removed in future releases.
	CookieReuse bool `yaml:"cookie-reuse,omitempty" json:"cookie-reuse,omitempty" jsonschema:"title=optional cookie reuse enable,description=Optional setting that enables cookie reuse"`

	// description: |
	//   DisableCookie is an optional setting that disables cookie reuse
	DisableCookie bool `yaml:"disable-cookie,omitempty" json:"disable-cookie,omitempty" jsonschema:"title=optional disable cookie reuse,description=Optional setting that disables cookie reuse"`

	// description: |
	//   DisableHTTPCache turns off HTTP caching for this request. It cannot turn caching on when -http-cache is unset.
	DisableHTTPCache bool `yaml:"disable-http-cache,omitempty" json:"disable-http-cache,omitempty" jsonschema:"title=disable HTTP cache,description=Turns off HTTP caching for this request; cannot enable cache when -http-cache is unset"`

	// description: |
	//   Enables force reading of the entire raw unsafe request body ignoring
	//   any specified content length headers.
	ForceReadAllBody bool `yaml:"read-all,omitempty" json:"read-all,omitempty" jsonschema:"title=force read all body,description=Enables force reading of entire unsafe http request body"`
	// description: |
	//   Redirects specifies whether redirects should be followed by the HTTP Client.
	//
	//   This can be used in conjunction with `max-redirects` to control the HTTP request redirects.
	Redirects bool `yaml:"redirects,omitempty" json:"redirects,omitempty" jsonschema:"title=follow http redirects,description=Specifies whether redirects should be followed by the HTTP Client"`
	// description: |
	//   Redirects specifies whether only redirects to the same host should be followed by the HTTP Client.
	//
	//   This can be used in conjunction with `max-redirects` to control the HTTP request redirects.
	HostRedirects bool `yaml:"host-redirects,omitempty" json:"host-redirects,omitempty" jsonschema:"title=follow same host http redirects,description=Specifies whether redirects to the same host should be followed by the HTTP Client"`
	// description: |
	//   ProtocolRedirects specifies whether only redirects within the same protocol should be followed.
	//
	//   When set to true with redirects enabled, cross-protocol redirects (e.g. HTTP to HTTPS) will be blocked.
	ProtocolRedirects bool `yaml:"protocol-redirects,omitempty" json:"protocol-redirects,omitempty" jsonschema:"title=follow same protocol http redirects,description=Specifies whether only same-protocol redirects should be followed by the HTTP Client"`
	// description: |
	//   Pipeline defines if the attack should be performed with HTTP 1.1 Pipelining
	//
	//   All requests must be idempotent (GET/POST). This can be used for race conditions/billions requests.
	Pipeline bool `yaml:"pipeline,omitempty" json:"pipeline,omitempty" jsonschema:"title=perform HTTP 1.1 pipelining,description=Pipeline defines if the attack should be performed with HTTP 1.1 Pipelining"`
	// description: |
	//   Unsafe specifies whether to use rawhttp engine for sending Non RFC-Compliant requests.
	//
	//   This uses the [rawhttp](https://github.com/projectdiscovery/rawhttp) engine to achieve complete
	//   control over the request, with no normalization performed by the client.
	Unsafe bool `yaml:"unsafe,omitempty" json:"unsafe,omitempty" jsonschema:"title=use rawhttp non-strict-rfc client,description=Unsafe specifies whether to use rawhttp engine for sending Non RFC-Compliant requests"`
	// description: |
	//   Race determines if all the request have to be attempted at the same time (Race Condition)
	//
	//   The actual number of requests that will be sent is determined by the `race_count`  field.
	Race bool `yaml:"race,omitempty" json:"race,omitempty" jsonschema:"title=perform race-http request coordination attack,description=Race determines if all the request have to be attempted at the same time (Race Condition)"`
	// description: |
	//   ReqCondition automatically assigns numbers to requests and preserves their history.
	//
	//   This allows matching on them later for multi-request conditions.
	// Deprecated: request condition will be detected automatically (https://github.com/projectdiscovery/nuclei/issues/2393)
	ReqCondition bool `yaml:"req-condition,omitempty" json:"req-condition,omitempty" jsonschema:"title=preserve request history,description=Automatically assigns numbers to requests and preserves their history"`
	// description: |
	//   RetryAfter sends the request again when the host answers 429 or 503 with
	//   a Retry-After header, after waiting what the header asks for. Off by
	//   default, so a template that matches a rate-limit status still sees it.
	RetryAfter bool `yaml:"retry-after,omitempty" json:"retry-after,omitempty" jsonschema:"title=send the request again when the host asks for it,description=Send the request again when the host answers 429 or 503 with a Retry-After header"`
	// description: |
	//   StopAtFirstMatch stops the execution of the requests and template as soon as a match is found.
	StopAtFirstMatch bool `yaml:"stop-at-first-match,omitempty" json:"stop-at-first-match,omitempty" jsonschema:"title=stop at first match,description=Stop the execution after a match is found"`
	// description: |
	//   SkipVariablesCheck skips the check for unresolved variables in request
	SkipVariablesCheck bool `yaml:"skip-variables-check,omitempty" json:"skip-variables-check,omitempty" jsonschema:"title=skip variable checks,description=Skips the check for unresolved variables in request"`
	// description: |
	//   IterateAll iterates all the values extracted from internal extractors
	// Deprecated: Use flow instead . iterate-all will be removed in future releases
	IterateAll bool `yaml:"iterate-all,omitempty" json:"iterate-all,omitempty" jsonschema:"title=iterate all the values,description=Iterates all the values extracted from internal extractors"`
	// description: |
	//   DigestAuthUsername specifies the username for digest authentication
	DigestAuthUsername string `yaml:"digest-username,omitempty" json:"digest-username,omitempty" jsonschema:"title=specifies the username for digest authentication,description=Optional parameter which specifies the username for digest auth"`
	// description: |
	//   DigestAuthPassword specifies the password for digest authentication
	DigestAuthPassword string `yaml:"digest-password,omitempty" json:"digest-password,omitempty" jsonschema:"title=specifies the password for digest authentication,description=Optional parameter which specifies the password for digest auth"`
	// description: |
	//  DisablePathAutomerge disables merging target url path with raw request path
	DisablePathAutomerge bool `yaml:"disable-path-automerge,omitempty" json:"disable-path-automerge,omitempty" jsonschema:"title=disable auto merging of path,description=Disable merging target url path with raw request path"`
	// description: |
	//   Fuzz PreCondition is matcher-like field to check if fuzzing should be performed on this request or not
	FuzzPreCondition []*matchers.Matcher `yaml:"pre-condition,omitempty" json:"pre-condition,omitempty" jsonschema:"title=pre-condition for fuzzing/dast,description=PreCondition is matcher-like field to check if fuzzing should be performed on this request or not"`
	// description: |
	//  FuzzPreConditionOperator is the operator between multiple PreConditions for fuzzing Default is OR
	FuzzPreConditionOperator string                 `yaml:"pre-condition-operator,omitempty" json:"pre-condition-operator,omitempty" jsonschema:"title=condition between the filters,description=Operator to use between multiple per-conditions,enum=and,enum=or"`
	fuzzPreConditionOperator matchers.ConditionType `yaml:"-" json:"-"`
	// description: |
	//   GlobalMatchers marks matchers as static and applies globally to all result events from other templates
	GlobalMatchers bool `yaml:"global-matchers,omitempty" json:"global-matchers,omitempty" jsonschema:"title=global matchers,description=marks matchers as static and applies globally to all result events from other templates"`
}

func (e Request) JSONSchemaExtend(base *jsonschema.Schema) {
	schema.ExtendSchema(httpRequestMetadata, base)
	schema.ApplyAnyOfRequired(httpRequestAnyOfRequired, base)

	// Headers accept string/int/bool values in templates.
	headersSchema, ok := base.Properties.Get("headers")
	if !ok {
		return
	}
	headersSchema.PatternProperties = map[string]*jsonschema.Schema{
		".*": {
			OneOf: []*jsonschema.Schema{
				{Type: "string"},
				{Type: "integer"},
				{Type: "boolean"},
			},
		},
	}
	headersSchema.Ref = ""
}

// Options returns executer options for http request
func (r *Request) Options() *protocols.ExecutorOptions {
	return r.options
}

// RequestPartDefinitions contains a mapping of request part definitions and their
// description. Multiple definitions are separated by commas.
// Definitions not having a name (generated on runtime) are prefixed & suffixed by <>.
var RequestPartDefinitions = map[string]string{
	"template-id":           "ID of the template executed",
	"template-info":         "Info Block of the template executed",
	"template-path":         "Path of the template executed",
	"host":                  "Host is the input to the template",
	"matched":               "Matched is the input which was matched upon",
	"type":                  "Type is the type of request made",
	"request":               "HTTP request made from the client",
	"response":              "HTTP response received from server",
	"status_code":           "Status Code received from the Server",
	"body":                  "HTTP response body received from server (default)",
	"raw_body":              "HTTP response body as received, before content decoding",
	"raw_response":          "HTTP response headers followed by raw_body",
	"content_length":        "HTTP Response content length",
	"header,all_headers":    "HTTP response headers",
	"duration":              "HTTP request time duration",
	"all":                   "HTTP response body + headers",
	"cookies_from_response": "HTTP response cookies in name:value format",
	"headers_from_response": "HTTP response headers in name:value format",
	"tls_version":           "TLS version negotiated for the HTTP connection",
	"cipher":                "TLS cipher suite negotiated for the HTTP connection",
	"key_exchange":          "TLS key exchange group negotiated for the HTTP connection",
	"sni":                   "SNI value used in the TLS handshake",
	"subject_cn":            "Leaf certificate subject common name",
	"subject_dn":            "Leaf certificate subject distinguished name",
	"subject_an":            "Leaf certificate subject alternative names",
	"subject_org":           "Leaf certificate subject organization",
	"issuer_cn":             "Leaf certificate issuer common name",
	"issuer_dn":             "Leaf certificate issuer distinguished name",
	"issuer_org":            "Leaf certificate issuer organization",
	"serial":                "Leaf certificate serial number",
	"fingerprint_hash":      "Leaf certificate fingerprint hashes (md5/sha1/sha256)",
	"not_before":            "Leaf certificate not-before timestamp",
	"not_after":             "Leaf certificate not-after timestamp",
	"expired":               "Whether the leaf certificate has expired",
	"self_signed":           "Whether the leaf certificate is self-signed",
	"mismatched":            "Whether the leaf certificate does not match the SNI hostname",
	"domains":               "Deduplicated domains from subject CN and SANs",
	"wildcard_certificate":  "Whether the leaf certificate is a wildcard certificate",
	"emails":                "Email addresses embedded in the leaf certificate",
}

// GetID returns the unique ID of the request if any.
func (request *Request) GetID() string {
	return request.ID
}

// IteratesAllValues reports whether the request sends one request per value of
// a value an extractor produced more than once.
func (request *Request) IteratesAllValues() bool {
	return request.IterateAll
}

func (request *Request) isRaw() bool {
	return len(request.Raw) > 0
}

// Compile compiles the protocol request for further execution.
func (request *Request) Compile(options *protocols.ExecutorOptions) error {
	if err := request.validate(); err != nil {
		return errors.Wrap(err, "validation error")
	}
	if options.Options != nil && options.Options.VerifyTLS {
		if err := refuseUnverifiableTLS(request); err != nil {
			return err
		}
	}

	// Analyze connection reuse policy to determine if we can safely reuse connections
	forceHTTP2 := options.Options != nil && options.Options.ForceAttemptHTTP2
	reusePolicy := request.AnalyzeConnectionReuse(forceHTTP2)
	request.connectionReusePolicy = reusePolicy

	// Determine if keep-alive should be disabled
	// If policy is ReuseUnsafe, we must disable keep-alive to preserve existing behavior
	// Otherwise, use the standard logic (which may enable keep-alive)
	var disableKeepAlive bool
	switch reusePolicy {
	case ReuseUnsafe:
		// Preserve existing behavior: disable keep-alive for unsafe requests
		disableKeepAlive = true
	case ReuseSafe:
		// Enable keep-alive for safe requests to allow connection pooling
		disableKeepAlive = false
	default:
		// ReuseUnknown: keep-alive stays enabled so the per-host client pool can
		// reuse connections (matches the default pooling behavior)
		disableKeepAlive = false
	}

	connectionConfiguration := &httpclientpool.Configuration{
		Threads:          request.Threads,
		MaxRedirects:     request.MaxRedirects,
		NoTimeout:        false,
		DisableCookie:    request.DisableCookie,
		DisableHTTPCache: request.DisableHTTPCache,
		Connection: &httpclientpool.ConnectionConfiguration{
			DisableKeepAlive: disableKeepAlive,
		},
		RedirectFlow: httpclientpool.DontFollowRedirect,
	}
	var customTimeout int
	if request.Analyzer != nil && request.Analyzer.Name == "time_delay" {
		var timeoutVal int
		if timeout, ok := request.Analyzer.Parameters["sleep_duration"]; ok {
			timeoutVal, _ = timeout.(int)
		} else {
			timeoutVal = 5
		}

		// Add 5x buffer to the timeout
		customTimeout = int(math.Ceil(float64(timeoutVal) * 5))
	}
	if customTimeout > 0 {
		connectionConfiguration.Connection.CustomMaxTimeout = time.Duration(customTimeout) * time.Second
	}

	if request.Redirects || options.Options.FollowRedirects {
		connectionConfiguration.RedirectFlow = httpclientpool.FollowAllRedirect
	}
	if request.HostRedirects || options.Options.FollowHostRedirects {
		connectionConfiguration.RedirectFlow = httpclientpool.FollowSameHostRedirect
	}
	if request.ProtocolRedirects {
		if connectionConfiguration.RedirectFlow == httpclientpool.FollowSameHostRedirect {
			// keep the host restriction: protocol-redirects narrows host-redirects
			connectionConfiguration.RedirectFlow = httpclientpool.FollowSameHostSameSchemeRedirect
		} else {
			connectionConfiguration.RedirectFlow = httpclientpool.FollowSameSchemeRedirect
		}
	}

	// Redirects take their rate-limit slots inside the request, so the request's
	// own deadline bounds the chain instead of a client clock (see sendDeadline).
	if connectionConfiguration.RedirectFlow != httpclientpool.DontFollowRedirect &&
		(options.Options.RateLimit > 0 || options.Options.PerHostRateLimit) {
		connectionConfiguration.NoChainTimeout = true
	}

	// If we have request level timeout, ignore http client timeouts
	for _, req := range request.Raw {
		if hasTimeoutAnnotation(req) {
			connectionConfiguration.NoTimeout = true
		}
	}
	request.connConfiguration = connectionConfiguration
	request.customHeaders = make(map[string]string)

	// The connection goes through the execution's default dialer, so the cname
	// lookup must ask the same resolver, not the embedder's dialer.
	dialer, err := networkclientpool.Get(options.Options, &networkclientpool.Configuration{})
	if err != nil {
		return errors.Wrap(err, "could not get dialer")
	}
	request.dialer = dialer
	request.bodySize = &bodySizeEstimate{}

	request.options = options
	for _, option := range request.options.Options.CustomHeaders {
		parts := strings.SplitN(option, ":", 2)
		if len(parts) != 2 {
			continue
		}
		request.customHeaders[parts[0]] = strings.TrimSpace(parts[1])
	}

	if request.Body != "" && !strings.Contains(request.Body, "\r\n") {
		request.Body = strings.ReplaceAll(request.Body, "\n", "\r\n")
	}
	if len(request.Raw) > 0 {
		for i, raw := range request.Raw {
			if !strings.Contains(raw, "\r\n") {
				request.Raw[i] = strings.ReplaceAll(raw, "\n", "\r\n")
			}
		}
		request.rawhttpClient = httpclientpool.GetRawHTTP(options)
	}
	if options.Options != nil && options.Options.ReplayProxy != "" {
		client, err := newReplayClient(options.Options)
		if err != nil {
			return err
		}
		request.replayClient = client
	}
	if len(request.Matchers) > 0 || len(request.Extractors) > 0 {
		compiled := &request.Operators
		compiled.ExcludeMatchers = options.ExcludeMatchers
		compiled.TemplateID = options.TemplateID
		if compileErr := compiled.Compile(); compileErr != nil {
			return errors.Wrap(compileErr, "could not compile operators")
		}
		// llm operators only evaluate once they hold the scan's client; without
		// it every llm path returns a negative result instead of an error.
		protocols.BindLLMOperators(compiled, options)
		request.CompiledOperators = compiled
	}

	// === fuzzing filters ===== //

	if request.FuzzPreConditionOperator != "" {
		request.fuzzPreConditionOperator = matchers.ConditionTypes[request.FuzzPreConditionOperator]
	} else {
		request.fuzzPreConditionOperator = matchers.ORCondition
	}

	for _, filter := range request.FuzzPreCondition {
		if err := filter.CompileMatchers(); err != nil {
			return errors.Wrap(err, "could not compile matcher")
		}
	}

	if request.Analyzer != nil {
		if analyzer := analyzers.GetAnalyzer(request.Analyzer.Name); analyzer == nil {
			return errors.Errorf("analyzer %s not found", request.Analyzer.Name)
		}
	}

	// Resolve payload paths from vars if they exists
	for name, payload := range request.options.Options.Vars.AsMap() {
		payloadStr, ok := payload.(string)
		// check if inputs contains the payload
		var hasPayloadName bool
		// search for markers in all request parts
		var inputs []string
		inputs = append(inputs, request.Method.String(), request.Body)
		inputs = append(inputs, request.Raw...)
		for k, v := range request.customHeaders {
			inputs = append(inputs, fmt.Sprintf("%s: %s", k, v))
		}
		for k, v := range request.Headers {
			inputs = append(inputs, fmt.Sprintf("%s: %s", k, v))
		}

		for _, input := range inputs {
			if expressions.ContainsVariablesWithNames(map[string]interface{}{name: payload}, input) == nil {
				hasPayloadName = true
				break
			}
		}
		if ok && hasPayloadName && fileutil.FileExists(payloadStr) {
			if request.Payloads == nil {
				request.Payloads = make(map[string]interface{})
			}
			request.Payloads[name] = payloadStr
		}
	}

	// tries to drop unused payloads - by marshaling sections that might contain the payload
	unusedPayloads := make(map[string]struct{})
	requestSectionsToCheck := []interface{}{
		request.customHeaders, request.Headers, request.Matchers,
		request.Extractors, request.Body, request.Path, request.Raw, request.Fuzzing,
	}
	if requestSectionsToCheckData, err := json.Marshal(requestSectionsToCheck); err == nil {
		for payload := range request.Payloads {
			if bytes.Contains(requestSectionsToCheckData, []byte(payload)) {
				continue
			}
			unusedPayloads[payload] = struct{}{}
		}
	}
	for payload := range unusedPayloads {
		delete(request.Payloads, payload)
	}

	request.dependentPayloadThreads = 0
	if len(request.Payloads) > 0 {
		request.generator, err = generators.New(request.Payloads, request.AttackType.Value, request.options.TemplatePath, request.options.Catalog, request.options.Options.AttackType, request.options.Options)
		if err != nil {
			return errors.Wrap(err, "could not parse payloads")
		}
	}
	request.options = options
	request.totalRequests = request.Requests()

	if len(request.Fuzzing) > 0 {
		if request.Unsafe {
			return errors.New("cannot use unsafe with http fuzzing templates")
		}
		for _, rule := range request.Fuzzing {
			if fuzzingMode := options.Options.FuzzingMode; fuzzingMode != "" {
				rule.Mode = fuzzingMode
			}
			if fuzzingType := options.Options.FuzzingType; fuzzingType != "" {
				rule.Type = fuzzingType
			}
			if err := rule.Compile(request.generator, request.options); err != nil {
				return errors.Wrap(err, "could not compile fuzzing rule")
			}
		}
	}
	if len(request.Payloads) > 0 {
		// Multi-request matchers and dynamic extractors depend on ordered responses
		// across a payload iteration, so they use the standard engine.
		hasMultipleRequests := false
		if len(request.Raw)+len(request.Path) > 1 {
			hasMultipleRequests = true
		}
		// look for dynamic extractor ( internal: true with named extractor)
		hasNamedInternalExtractor := false
		for _, extractor := range request.Extractors {
			if extractor.Internal && extractor.Name != "" {
				hasNamedInternalExtractor = true
				break
			}
		}
		// Numbered response parts (status_code_1, body_2, ...) are recorded with the
		// position of the request in the sequence, and later requests read them from
		// the earlier ones. The parallel path sends every request of a payload
		// combination on its own as request 0, so the numbered parts never exist.
		needsRequestHistory := request.NeedsRequestCondition()
		if hasMultipleRequests && (hasNamedInternalExtractor || needsRequestHistory) {
			if request.PayloadThreads > 0 && request.canRunDependentPayloadsConcurrently() {
				request.dependentPayloadThreads = request.PayloadThreads
			}
			if request.dependentPayloadThreads == 0 {
				stats.Increment(SetThreadToCountZero)
			}
			request.Threads = 0
		} else {
			request.Threads = options.GetThreadsForNPayloadRequests(request.Requests(), request.Threads)
		}
	}
	if request.PayloadThreads > 0 && request.dependentPayloadThreads == 0 {
		return errors.New("payload-threads requires multiple requests, dynamic extractors or indexed response conditions, and independent payload groups without iterate-all, interactsh, or @once")
	}

	// Avoid reusing client-side HTTP proxy connections for the legacy non-threaded spray path.
	if shouldDisableKeepAliveForHTTPProxy(request, options) {
		request.connConfiguration.Connection.DisableKeepAlive = true
	}
	request.sharesResponse = canShareResponse(request, options.Flow)
	request.readsDuration = !request.sharesResponse && reads(request, options.Flow, "duration")
	request.readsRawResponse = request.readsRawResponse || reads(request, options.Flow, rawParts...)
	request.maySendElsewhere = sendsElsewhere(request)
	return nil
}

// MaySendElsewhere reports whether a request of the block may go to an address
// other than its target's, such as another port. It is false for a block that
// sends only to the target, and it is false before Compile.
func (e *Request) MaySendElsewhere() bool {
	return e.maySendElsewhere
}

// sendsElsewhere reports whether any request of the block may go to an address
// other than its target's. A false positive only moves the skip of a request to
// a down target from the engine to the request path, which then skips each
// request to that address instead of ending the block, so every form that is
// not known to stay at the target counts. That is a
// self-contained request, which names its own destination, a path that does
// not start with {{BaseURL}} or {{RootURL}}, or that continues them with
// anything but a path, query or fragment, such as a port, and a raw request
// with a @Host annotation. A raw request line names only a path to send to the
// target: raw.Parse drops the host and port of an absolute URL there.
func sendsElsewhere(request *Request) bool {
	return request.SelfContained ||
		slices.ContainsFunc(request.Path, pathMayLeaveTarget) ||
		slices.ContainsFunc(request.Raw, hasHostAnnotation)
}

// pathMayLeaveTarget reports whether path may go to an address other than the
// target's.
func pathMayLeaveTarget(path string) bool {
	for _, variable := range []string{"{{BaseURL}}", "{{RootURL}}"} {
		if rest, found := strings.CutPrefix(path, variable); found {
			return rest != "" && strings.IndexByte("/?#", rest[0]) < 0
		}
	}

	return true
}

// hasHostAnnotation reports whether rawRequest has a @Host annotation.
func hasHostAnnotation(rawRequest string) bool {
	annotations, _ := raw.SplitAnnotations(rawRequest)

	return reHostAnnotation.MatchString(annotations)
}

// rawParts hold a response as received, before content decoding.
var rawParts = []string{"raw_body", "raw_response"}

// KeepRawResponses makes every request of a template keep raw responses when
// any of them or the flow reads raw parts, as a request can read those of an
// earlier one. It is called before the requests are compiled.
func KeepRawResponses(requests []*Request, flow string) {
	if !slices.ContainsFunc(requests, func(request *Request) bool { return reads(request, flow, rawParts...) }) {
		return
	}
	for _, request := range requests {
		request.readsRawResponse = true
	}
}

// keepsRawResponse reports whether responses keep their bytes as received,
// for this request's raw parts or for global matchers reading its events.
func (request *Request) keepsRawResponse() bool {
	return request.readsRawResponse || request.options.GlobalMatchers.Reads(rawParts...)
}

// canShareResponse reports whether a response another template got for the
// same request is as good as sending it again. A shared response arrives at
// once, so nothing that measures time may take one: race requests, timing
// analyzers, and a request whose operators or flow read the duration.
func canShareResponse(request *Request, flow string) bool {
	return !request.Race && request.Analyzer == nil && !reads(request, flow, "duration")
}

// reads reports whether the operators or flow of request may read any of
// parts. The operators are searched whole, so a new field that can read a
// part, as LLM matcher inputs do, is covered without being listed.
func reads(request *Request, flow string, parts ...string) bool {
	operators, err := json.Marshal(request.Operators)
	if err != nil {
		return true
	}
	// A later request can read an earlier raw part from its own body, path,
	// headers, or raw request, not only from its operators.
	fields, err := json.Marshal(struct {
		Path    []string          `json:"path,omitempty"`
		Raw     []string          `json:"raw,omitempty"`
		Body    string            `json:"body,omitempty"`
		Headers map[string]string `json:"headers,omitempty"`
	}{request.Path, request.Raw, request.Body, request.Headers})
	if err != nil {
		return true
	}
	return slices.ContainsFunc(parts, func(part string) bool {
		needle := []byte(part)
		return strings.Contains(flow, part) || bytes.Contains(operators, needle) || bytes.Contains(fields, needle)
	})
}

// RebuildGenerator rebuilds the generator for the request
func (request *Request) RebuildGenerator() error {
	generator, err := generators.New(request.Payloads, request.AttackType.Value, request.options.TemplatePath, request.options.Catalog, request.options.Options.AttackType, request.options.Options)
	if err != nil {
		return errors.Wrap(err, "could not parse payloads")
	}
	request.generator = generator
	return nil
}

// Requests returns the total number of requests the YAML rule will perform
func (request *Request) Requests() int {
	// a race block sends race_count copies of its first request, however many
	// entries it has, and it does so before it looks at fuzzing rules
	if request.sendsRaceCopies() {
		return request.RaceNumberRequests
	}
	// fuzzing requests depend on each input's parameters and add themselves to
	// the total as they are sent; any path or raw is not sent as such
	if len(request.Fuzzing) > 0 {
		return 0
	}
	generator := request.newGenerator(false)
	return generator.Total()
}

const (
	SetThreadToCountZero = "set-thread-count-to-zero"
)

// ConnectionReusePolicy determines whether a request can safely reuse connections
type ConnectionReusePolicy int

const (
	// ReuseUnknown indicates the policy hasn't been analyzed yet
	ReuseUnknown ConnectionReusePolicy = iota
	// ReuseSafe indicates the request can safely reuse connections (enable connection pooling)
	ReuseSafe
	// ReuseUnsafe indicates the request must close connections (preserve existing behavior)
	ReuseUnsafe
)

func init() {
	stats.NewEntry(SetThreadToCountZero, "Setting thread count to 0 for %d templates, dynamic extractors and numbered request conditions are not supported with parallel payloads yet")
}

// UpdateOptions replaces this request's options with a new copy
func (r *Request) UpdateOptions(opts *protocols.ExecutorOptions) {
	r.Operators = protocols.CloneOperators(r.Operators)
	r.FuzzPreCondition = protocols.CloneMatchers(r.FuzzPreCondition)
	if r.options == nil {
		if opts != nil {
			r.options = opts.Copy()
		}
		return
	}
	r.options = r.options.Copy()
	r.options.ApplyNewEngineOptions(opts)
}

// HasFuzzing indicates whether the request has fuzzing rules defined.
func (request *Request) HasFuzzing() bool {
	return len(request.Fuzzing) > 0
}

// shouldDisableKeepAliveForHTTPProxy preserves the pre-pooling behavior only for
// standard HTTP proxies in non-threaded template/auto spray scans.
func shouldDisableKeepAliveForHTTPProxy(request *Request, options *protocols.ExecutorOptions) bool {
	if request == nil || options == nil || options.Options == nil || options.Options.AliveHttpProxy == "" {
		return false
	}
	return request.Threads <= 0 && request.dependentPayloadThreads <= 0 && options.Options.ScanStrategy != scanstrategy.HostSpray.String()
}

// AnalyzeConnectionReuse determines if a request can safely reuse connections.
// Returns ReuseUnsafe if connection closure is required, ReuseSafe otherwise.
// This analysis ensures backward compatibility by preserving connection-close behavior
// when necessary while enabling connection pooling for other requests.
//
// forceHTTP2 reports whether HTTP/2 may be negotiated (only possible when the
// user enables it, since the pooled transport sets custom dial hooks). It only
// affects the time_delay analyzer decision below.
func (r *Request) AnalyzeConnectionReuse(forceHTTP2 bool) ConnectionReusePolicy {
	// Priority 0: race requests need dedicated connections. Race uses a
	// one-shot synced body gate that breaks if a connection is reused and the
	// body is re-read, and reusing a single keep-alive connection would also
	// serialize the requests and defeat the race.
	//
	// Pipelined requests are not listed: the pipeline client dials its own
	// connections, so the pool never serves them. ReuseUnsafe would only add
	// "Connection: close" to each request, and the server would then close the
	// connection that the block's other requests are waiting on.
	if r.Race {
		return ReuseUnsafe
	}

	// Priority 1: Check for explicit "Connection: close" header in raw requests
	for _, raw := range r.Raw {
		if hasConnectionCloseHeader(raw) {
			return ReuseUnsafe
		}
	}

	// Priority 2: Check for "Connection: close" in regular headers
	for key, value := range r.Headers {
		if strings.EqualFold(key, "Connection") && strings.Contains(strings.ToLower(value), "close") {
			return ReuseUnsafe
		}
	}

	// Priority 3: time-based analyzers. The time_delay analyzer measures only the
	// server-side window (httptrace WroteHeaders -> GotFirstResponseByte), so
	// connection setup is excluded from the timing. Under HTTP/1.1 net/http never
	// shares an in-flight connection, so keep-alive reuse saves handshakes without
	// affecting the measurement -> safe to reuse. Under HTTP/2 concurrent sleeping
	// probes can multiplex onto one connection and add timing jitter, so force
	// fresh connections only in that case to keep detection error-free.
	if r.Analyzer != nil && r.Analyzer.Name == "time_delay" {
		if forceHTTP2 {
			return ReuseUnsafe
		}
		return ReuseSafe
	}

	// Default: Safe to reuse - enable connection pooling
	return ReuseSafe
}

// hasConnectionCloseHeader checks if a raw HTTP request contains "Connection: close"
// Case-insensitive check for both "Connection:" and "close"
func hasConnectionCloseHeader(raw string) bool {
	rawLower := strings.ToLower(raw)
	// Check for "connection:" header
	if !strings.Contains(rawLower, "connection:") {
		return false
	}
	// Check for "close" value after "connection:"
	// Handle various formats: "Connection: close", "Connection:Close", "Connection: close\r\n", etc.
	connIdx := strings.Index(rawLower, "connection:")
	if connIdx == -1 {
		return false
	}
	// Extract the value after "connection:"
	valueStart := connIdx + len("connection:")
	// Skip whitespace
	for valueStart < len(rawLower) && (rawLower[valueStart] == ' ' || rawLower[valueStart] == '\t') {
		valueStart++
	}
	// Check if the value contains "close"
	value := rawLower[valueStart:]
	// Find end of line or end of string
	if newlineIdx := strings.IndexAny(value, "\r\n"); newlineIdx != -1 {
		value = value[:newlineIdx]
	}
	return strings.Contains(value, "close")
}

// IsOriginScoped reports whether every request this block makes is fixed by the
// target's origin, so two targets differing only by path or query produce byte
// identical requests. Paths built from {{BaseURL}} or {{Path}} carry the
// target's own path and are therefore not origin scoped, and raw requests,
// payloads and fuzzing all vary the request independently of the origin.
func (request *Request) IsOriginScoped() bool {
	if len(request.Raw) > 0 || len(request.Path) == 0 {
		return false
	}
	if len(request.Payloads) > 0 || request.Fuzzing != nil {
		return false
	}
	for _, path := range request.Path {
		if !strings.Contains(path, "{{RootURL}}") || carriesTargetPath(path) {
			return false
		}
	}
	if carriesTargetPath(request.Body) {
		return false
	}
	for _, value := range request.Headers {
		if carriesTargetPath(value) {
			return false
		}
	}
	return true
}

// sendsRaceCopies reports whether the block sends race_count copies of its
// first request at once. Without race_count, or in a pipeline, a block with
// race set runs as any other.
func (e *Request) sendsRaceCopies() bool {
	return e.Race && !e.Pipeline && e.RaceNumberRequests > 0
}

// carriesTargetPath reports whether a value interpolates the target's own path.
func carriesTargetPath(value string) bool {
	return strings.Contains(value, "{{BaseURL}}") || strings.Contains(value, "{{Path}}")
}

// errUnverifiableTLS is the compile error of a request -verify-tls cannot cover.
var errUnverifiableTLS = errors.New("is sent through rawhttp, which cannot verify the tls certificate: not run with -verify-tls")

// refuseUnverifiableTLS refuses unsafe and pipeline requests under
// -verify-tls. Both go through rawhttp, which takes no TLS configuration and
// never checks a certificate, and an unsafe request may follow a redirect from
// http to https, so the scheme of the target does not make it safe either.
func refuseUnverifiableTLS(request *Request) error {
	switch {
	case request.Unsafe:
		return errors.Wrap(errUnverifiableTLS, "unsafe request")
	case request.Pipeline:
		return errors.Wrap(errUnverifiableTLS, "pipeline request")
	}
	return nil
}
