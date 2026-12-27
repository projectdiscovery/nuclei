package dsl

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/govaluate"
	gojarm "github.com/projectdiscovery/jarm-go"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryabledns"
	sliceutil "github.com/projectdiscovery/utils/slice"
	"golang.org/x/net/idna"
)

// EvalWithContext evaluates an expression with the scan authority and template
// sandbox in ctx. Network helpers are bound only when ctx carries options, and
// file() only when ctx carries a file load context; otherwise the global
// registry denies them. Cached expressions remain context-free; scan authority
// is never stored in them.
//
// An expression that calls a network helper is parsed against a helper set bound
// to one scan. That set and that parse are kept, because a matcher evaluates the
// same expression for every request and neither depends on the values. An
// expression that calls file() is bound again on every call.
func EvalWithContext(expression *govaluate.EvaluableExpression, values map[string]interface{}, ctx *EvalContext) (interface{}, error) {
	if ctx == nil {
		return expression.Evaluate(values)
	}

	source := expression.String()
	binding := helperBinding{}
	if len(source) <= maxCachedSourceLen {
		if ctx.Options != nil && hasNetworkHelper(source) {
			binding.options = ctx.Options
		}
		if ctx.Files != nil && hasFileHelper(source) {
			binding.files = ctx.Files
		}
	} else {
		stripped := stripQuotedStrings(source)
		if ctx.Options != nil && networkHelperCall.MatchString(stripped) {
			binding.options = ctx.Options
		}
		if ctx.Files != nil && fileHelperCall.MatchString(stripped) {
			binding.files = ctx.Files
		}
	}
	if binding == (helperBinding{}) {
		return expression.Evaluate(values)
	}

	// A binding that holds a file context is not kept: the context holds the
	// files the template read, and a global cache would outlive its scan.
	cacheable := len(source) <= maxCachedSourceLen && binding.files == nil
	key := boundExpressionKey{helperBinding: binding, source: source}
	if cacheable {
		if cached, ok := boundExpressions.load(key); ok {
			return cached.Evaluate(values)
		}
	}

	bound, err := govaluate.NewEvaluableExpressionWithFunctions(source, boundHelperFunctions(binding))
	if err != nil {
		return nil, err
	}

	if cacheable {
		boundExpressions.store(key, bound)
	}

	return bound.Evaluate(values)
}

// helperBinding is what a helper set is bound to: the scan authority for the
// network helpers, the template sandbox for file(). A nil field leaves that
// helper to the global registry, which denies it.
type helperBinding struct {
	options *types.Options
	files   *FileLoadContext
}

// boundExpressionKey identifies a parse against one helper binding.
type boundExpressionKey struct {
	helperBinding
	source string
}

// boundHelperFunctions returns the helper set bound to binding. A set without a
// file context is built once per binding: cloning the registry and building the
// closures for every evaluation was the cost of every network helper call. A set
// with a file context is built on every call.
func boundHelperFunctions(binding helperBinding) map[string]govaluate.ExpressionFunction {
	cacheable := binding.files == nil
	if cacheable {
		if cached, ok := boundHelpers.Load(binding); ok {
			return cached.(map[string]govaluate.ExpressionFunction)
		}
	}

	functions := maps.Clone(HelperFunctions)
	if options := binding.options; options != nil {
		functions["resolve"] = func(args ...interface{}) (interface{}, error) { return resolve(options, args...) }
		functions["public_ip"] = func(args ...interface{}) (interface{}, error) { return publicIP(options, args...) }
		functions["publicip"] = functions["public_ip"]
		functions["jarm"] = func(args ...interface{}) (interface{}, error) { return jarm(options, args...) }
	}
	if files := binding.files; files != nil {
		functions["file"] = func(args ...interface{}) (interface{}, error) { return fileHelper(files, args...) }
	}

	if !cacheable {
		return functions
	}

	// Bounded: a process that runs many scans must not keep one set per scan.
	if boundHelperCount.Add(1) > maxBoundHelpers {
		boundHelpers.Range(func(key, _ any) bool {
			boundHelpers.Delete(key)
			return true
		})
		boundHelperCount.Store(1)
	}

	boundHelpers.Store(binding, functions)

	return functions
}

// networkHelperCall matches a helper invocation, not a substring in another
// identifier or a quoted string. The global registry still denies every
// network helper, so an unrecognized spelling cannot bypass the gate.
var networkHelperCall = regexp.MustCompile(`\b(?:public_ip|publicip|resolve|jarm)\s*\(`)

const (
	// maxBoundHelpers bounds the scans whose bound helper sets are kept.
	maxBoundHelpers = 64

	// maxCachedSourceLen keeps a request-specific source out of the caches. A
	// matcher such as len('{{body}}') > 0 has the response body inlined into
	// its expression before it is evaluated, and such a source changes with
	// every request: caching it would pin the responses, not the expressions.
	maxCachedSourceLen = 1024

	// maxNetworkHelperChecks bounds the expression texts whose helper-call
	// answer is kept. The answer depends on the text alone.
	maxNetworkHelperChecks = 4096
)

var (
	boundHelpers           sync.Map // helperBinding -> map[string]govaluate.ExpressionFunction
	boundHelperCount       atomic.Int64
	boundExpressions       boundedExpressionCache
	networkHelperCallCache boundedTextFlags
	fileHelperCallCache    boundedTextFlags
)

func hasNetworkHelper(expression string) bool {
	return hasHelperCall(&networkHelperCallCache, networkHelperCall, expression)
}

func hasFileHelper(expression string) bool {
	return hasHelperCall(&fileHelperCallCache, fileHelperCall, expression)
}

// hasHelperCall reports whether expression calls a helper that call matches,
// outside quoted strings. The answer depends on the text alone, so it is kept.
func hasHelperCall(cache *boundedTextFlags, call *regexp.Regexp, expression string) bool {
	cacheable := len(expression) <= maxCachedSourceLen
	if cacheable {
		if known, ok := cache.load(expression); ok {
			return known
		}
	}

	answer := call.MatchString(stripQuotedStrings(expression))
	if cacheable {
		cache.store(expression, answer)
	}

	return answer
}

// boundedExpressionCache keeps the parses made against one helper binding.
type boundedExpressionCache struct {
	entries sync.Map
	size    atomic.Int64
}

func (c *boundedExpressionCache) load(key boundExpressionKey) (*govaluate.EvaluableExpression, bool) {
	value, ok := c.entries.Load(key)
	if !ok {
		return nil, false
	}

	return value.(*govaluate.EvaluableExpression), true
}

func (c *boundedExpressionCache) store(key boundExpressionKey, value *govaluate.EvaluableExpression) {
	if _, loaded := c.entries.LoadOrStore(key, value); loaded {
		return
	}

	if c.size.Add(1) > maxNetworkHelperChecks {
		c.entries.Clear()
		c.size.Store(1)
	}
}

// boundedTextFlags keeps one boolean answer per text.
type boundedTextFlags struct {
	entries sync.Map
	size    atomic.Int64
}

func (c *boundedTextFlags) load(key string) (bool, bool) {
	value, ok := c.entries.Load(key)
	if !ok {
		return false, false
	}

	return value.(bool), true
}

func (c *boundedTextFlags) store(key string, value bool) {
	if _, loaded := c.entries.LoadOrStore(key, value); loaded {
		return
	}

	if c.size.Add(1) > maxNetworkHelperChecks {
		c.entries.Clear()
		c.size.Store(1)
	}
}

func stripQuotedStrings(expression string) string {
	var builder strings.Builder
	builder.Grow(len(expression))

	for i := 0; i < len(expression); {
		char := expression[i]
		if char != '\'' && char != '"' {
			builder.WriteByte(char)
			i++
			continue
		}

		quote := char
		i++
		for i < len(expression) {
			if expression[i] == '\\' {
				i += 2
				continue
			}
			if expression[i] == quote {
				i++
				break
			}
			i++
		}
	}

	return builder.String()
}

func networkDialers(options *types.Options) (*protocolstate.Dialers, error) {
	if options == nil {
		return nil, ErrNetworkHelpersDisabled
	}

	state := protocolstate.GetDialersWithId(options.ExecutionId)
	if state == nil || state.Fastdialer == nil || state.NetworkPolicy == nil {
		return nil, fmt.Errorf("network DSL helpers require initialized scan dialers")
	}

	return state, nil
}

func canonicalNetworkHost(host string) (string, error) {
	if strings.Contains(host, `\`) {
		// Decode DNS presentation escapes before checking the host policy, using
		// the same wire representation as the resolver. Preserve escaped label dots.
		var wire [255]byte

		n, err := dns.PackDomainName(dns.Fqdn(host), wire[:], 0, nil, false)
		if err != nil {
			return "", err
		}

		host, _, err = dns.UnpackDomainName(wire[:n], 0)
		if err != nil {
			return "", err
		}
		host = decodeDNSByteEscapes(host)
	}

	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}

	// Match the dialer's IDNA conversion without rejecting DNS service labels.
	return idna.ToASCII(strings.ToLower(host))
}

// decodeDNSByteEscapes turns decimal byte escapes left by DNS unpacking for
// non-ASCII bytes back into raw UTF-8 before IDNA conversion. A run of escapes
// that is not valid UTF-8 stays escaped: a label can hold a byte that is not
// part of any UTF-8 sequence, and writing that byte raw would make the IDNA
// conversion fail on a name whose escaped presentation it accepted.
func decodeDNSByteEscapes(host string) string {
	var builder strings.Builder
	builder.Grow(len(host))

	for i := 0; i < len(host); {
		// An escaped backslash is a literal backslash, not the start of a byte
		// escape, so the pair is consumed together and kept as written. Without
		// this, the second backslash of a doubled pair starts a run that can
		// decode: in `foo\\195\188.example.` the run would be the two bytes of a
		// UTF-8 sequence and the label would lose its escapes.
		if host[i] == '\\' && i+1 < len(host) && host[i+1] == '\\' {
			builder.WriteString(`\\`)
			i += 2
			continue
		}
		if host[i] != '\\' || i+3 >= len(host) || !isDecimalByteEscape(host[i+1:i+4]) {
			builder.WriteByte(host[i])
			i++
			continue
		}

		// A UTF-8 sequence arrives as a run of escaped bytes, so decode the
		// whole run at once and keep it only when it forms valid UTF-8.
		start := i
		escaped := make([]byte, 0, 4)
		for i+3 < len(host) && host[i] == '\\' && isDecimalByteEscape(host[i+1:i+4]) {
			value := int(host[i+1]-'0')*100 + int(host[i+2]-'0')*10 + int(host[i+3]-'0')
			if value < 0x80 || value > 0xff {
				break
			}
			escaped = append(escaped, byte(value))
			i += 4
		}
		if len(escaped) == 0 {
			builder.WriteByte(host[i])
			i++
			continue
		}
		if utf8.Valid(escaped) {
			builder.Write(escaped)
			continue
		}
		builder.WriteString(host[start:i])
	}

	return builder.String()
}

// isDecimalByteEscape reports whether s is a three-digit decimal byte escape
// body, the form DNS unpacking leaves behind.
func isDecimalByteEscape(s string) bool {
	return len(s) == 3 &&
		s[0] >= '0' && s[0] <= '9' &&
		s[1] >= '0' && s[1] <= '9' &&
		s[2] >= '0' && s[2] <= '9'
}

func networkHost(state *protocolstate.Dialers, host string) (string, error) {
	return networkHostFallback(state, host, false)
}

func fallbackNetworkHost(host string) string {
	decoded := strings.ToLower(strings.TrimSuffix(decodeDNSByteEscapes(host), "."))
	labels := strings.Split(decoded, ".")
	for i, label := range labels {
		if ascii, err := idna.ToASCII(label); err == nil {
			labels[i] = ascii
		}
	}
	return strings.Join(labels, ".")
}

// unicodeNetworkHost returns the host with each label that decodes written in
// Unicode. A name is converted label by label because one label the converter
// rejects, such as an invalid Punycode label, would otherwise hide the rest of
// the name from a policy rule written in Unicode.
func unicodeNetworkHost(host string) string {
	labels := strings.Split(host, ".")
	changed := false
	for index, label := range labels {
		unicode, err := idna.ToUnicode(label)
		if err != nil || unicode == "" || unicode == label {
			continue
		}
		labels[index] = unicode
		changed = true
	}
	if !changed {
		return ""
	}

	return strings.Join(labels, ".")
}

// encodeEscapedDots rewrites a dot escaped in DNS presentation as a decimal
// byte escape, so hostname exclusions do not match it as a label separator.
func encodeEscapedDots(host string) string {
	if !strings.Contains(host, `\.`) {
		return host
	}

	var builder strings.Builder
	builder.Grow(len(host))

	for i := 0; i < len(host); {
		if host[i] == '\\' && i+1 < len(host) {
			switch host[i+1] {
			case '\\':
				builder.WriteString(`\\`)
				i += 2
				continue
			case '.':
				builder.WriteString(`\046`)
				i += 2
				continue
			}
		}
		builder.WriteByte(host[i])
		i++
	}

	return builder.String()
}

// networkRuleMatches reports whether rule matches host at a dot that is a
// label separator, not a dot escaped inside a DNS label.
func networkRuleMatches(rule *regexp.Regexp, host string) bool {
	for _, loc := range rule.FindAllStringIndex(host, -1) {
		if loc[0] == loc[1] || host[loc[0]] != '.' {
			return true
		}
		backslashes := 0
		for i := loc[0] - 1; i >= 0 && host[i] == '\\'; i-- {
			backslashes++
		}
		if backslashes%2 == 0 {
			return true
		}
	}
	return false
}

func networkHostFallback(state *protocolstate.Dialers, host string, allowNormalizeError bool) (string, error) {
	canonical, err := canonicalNetworkHost(host)
	if err != nil {
		if !allowNormalizeError {
			return "", fmt.Errorf("normalize network DSL host %q: %w", host, err)
		}
		canonical = fallbackNetworkHost(host)
	}

	allowed := state.NetworkPolicy.Validate(encodeEscapedDots(host)) &&
		state.NetworkPolicy.Validate(encodeEscapedDots(strings.TrimSuffix(host, "."))) &&
		state.NetworkPolicy.Validate(encodeEscapedDots(canonical))

	unicodeHost := unicodeNetworkHost(canonical)

	for excluded := range state.NetworkPolicy.DenyRules {
		if !allowed {
			break
		}

		if strings.ContainsAny(excluded, `\^$*+?()[]{}|`) {
			rule := state.NetworkPolicy.DenyRules[excluded]
			if networkRuleMatches(rule, canonical+".") ||
				networkRuleMatches(rule, canonical) ||
				(unicodeHost != "" && unicodeHost != canonical &&
					(networkRuleMatches(rule, unicodeHost) || networkRuleMatches(rule, unicodeHost+"."))) {
				allowed = false
			}
			continue
		}

		normalized, err := canonicalNetworkHost(excluded)
		if err != nil {
			return "", fmt.Errorf("normalize network DSL exclusion %q: %w", excluded, err)
		}

		if normalized == excluded {
			continue
		}

		matched, err := regexp.MatchString(normalized, canonical)
		if err != nil {
			return "", fmt.Errorf("match network DSL exclusion %q: %w", excluded, err)
		}

		allowed = !matched
	}

	if !allowed {
		return "", fmt.Errorf("host %s denied by network policy", host)
	}

	return canonical, nil
}

func dialNetwork(ctx context.Context, state *protocolstate.Dialers, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}

	host, err = networkHost(state, host)
	if err != nil {
		return nil, err
	}

	// The dialer checks resolved IPs, including connections made through a proxy.
	return state.Fastdialer.Dial(ctx, network, net.JoinHostPort(host, port))
}

func resolve(options *types.Options, args ...interface{}) (interface{}, error) {
	argCount := len(args)
	if argCount == 0 || argCount > 2 {
		return nil, dsl.ErrInvalidDslFunction
	}

	format := "4"

	var dnsType uint16

	if len(args) > 1 {
		format = strings.ToLower(types.ToString(args[1]))
	}

	switch format {
	case "4", "a":
		dnsType = dns.TypeA
	case "6", "aaaa":
		dnsType = dns.TypeAAAA
	case "cname":
		dnsType = dns.TypeCNAME
	case "ns":
		dnsType = dns.TypeNS
	case "txt":
		dnsType = dns.TypeTXT
	case "srv":
		dnsType = dns.TypeSRV
	case "ptr":
		dnsType = dns.TypePTR
	case "mx":
		dnsType = dns.TypeMX
	case "soa":
		dnsType = dns.TypeSOA
	case "caa":
		dnsType = dns.TypeCAA
	default:
		return nil, fmt.Errorf("invalid dns type")
	}

	state, err := networkDialers(options)
	if err != nil {
		return nil, err
	}

	host, err := networkHost(state, types.ToString(args[0]))
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}

	dnsOptions := retryabledns.DefaultOptions
	if len(options.InternalResolversList) > 0 {
		dnsOptions.BaseResolvers = options.InternalResolversList
	}
	dnsOptions.Proxy = options.AliveSocksProxy

	dnsClient, err := retryabledns.NewWithOptions(dnsOptions)
	if err != nil {
		return nil, err
	}
	defer dnsClient.Close()

	// query
	rawResp, err := dnsClient.Query(host, dnsType)
	if err != nil {
		return nil, err
	}

	// A DNS answer must not reveal addresses that the scan excludes.
	for _, addresses := range [][]string{rawResp.A, rawResp.AAAA} {
		for _, address := range addresses {
			if !state.NetworkPolicy.Validate(address) {
				return nil, fmt.Errorf("resolve: address %s denied by network policy", address)
			}
		}
	}

	dnsValues := map[uint16][]string{
		dns.TypeA:     rawResp.A,
		dns.TypeAAAA:  rawResp.AAAA,
		dns.TypeCNAME: rawResp.CNAME,
		dns.TypeNS:    rawResp.NS,
		dns.TypeTXT:   rawResp.TXT,
		dns.TypeSRV:   rawResp.SRV,
		dns.TypePTR:   rawResp.PTR,
		dns.TypeMX:    rawResp.MX,
		dns.TypeCAA:   rawResp.CAA,
		dns.TypeSOA:   rawResp.GetSOARecords(),
	}

	// A CNAME answer can appear with any queried type, including A and AAAA.
	for _, name := range rawResp.CNAME {
		if name == "" {
			continue
		}
		if _, err := networkHostFallback(state, dns.Fqdn(name), true); err != nil {
			return nil, fmt.Errorf("resolve: %s answer: %w", dns.TypeToString[dns.TypeCNAME], err)
		}
	}

	// A DNS answer names hosts as well as addresses: the target of a CNAME
	// chain, the nameservers of a delegation, the exchange of an MX, the target
	// of an SRV, the name a PTR points at, and both names of an SOA. A template
	// that receives one of them resolves or dials it next, so an excluded host
	// must not be handed back either. A and AAAA were checked above as
	// addresses, TXT holds record text, and CAA issuer values are checked below;
	// every other type is checked here, so a type added to this map is covered
	// by default.
	switch dnsType {
	case dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeCNAME:
	case dns.TypeCAA:
		if rawResp.RawResp == nil {
			break
		}
		for _, record := range rawResp.RawResp.Answer {
			caa, ok := record.(*dns.CAA)
			if !ok {
				continue
			}
			tag := strings.ToLower(caa.Tag)
			if tag != "issue" && tag != "issuewild" && tag != "issuemail" {
				continue
			}
			value := caa.Value
			if i := strings.IndexByte(value, ';'); i >= 0 {
				value = value[:i]
			}
			value = strings.TrimRight(strings.TrimSpace(value), ".")
			if value == "" {
				continue
			}
			if _, err := networkHostFallback(state, dns.Fqdn(value), true); err != nil {
				return nil, fmt.Errorf("resolve: %s answer: %w", dns.TypeToString[dns.TypeCAA], err)
			}
		}
	default:
		for _, name := range dnsValues[dnsType] {
			if name == "" {
				continue
			}
			if _, err := networkHostFallback(state, dns.Fqdn(name), true); err != nil {
				return nil, fmt.Errorf("resolve: %s answer: %w", dns.TypeToString[dnsType], err)
			}
		}
	}

	if values, ok := dnsValues[dnsType]; ok {
		firstFound, found := sliceutil.FirstNonZero(values)
		if found {
			return firstFound, nil
		}
	}

	return "", fmt.Errorf("no records found")
}

func publicIP(options *types.Options, args ...interface{}) (interface{}, error) {
	if len(args) != 0 {
		return nil, dsl.ErrInvalidDslFunction
	}

	state, err := networkDialers(options)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialNetwork(ctx, state, network, address)
	}}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}

	response, err := client.Get("https://checkip.amazonaws.com/")
	if err != nil {
		return nil, fmt.Errorf("public_ip: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("public_ip: unexpected HTTP status %s", response.Status)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return nil, fmt.Errorf("public_ip: read response: %w", err)
	}

	address := strings.TrimSpace(string(body))
	if net.ParseIP(address) == nil {
		return nil, fmt.Errorf("public_ip: service returned an invalid IP address")
	}

	return address, nil
}

func jarm(options *types.Options, args ...interface{}) (interface{}, error) {
	if len(args) != 1 {
		return nil, dsl.ErrInvalidDslFunction
	}

	target, ok := args[0].(string)
	if !ok {
		return nil, fmt.Errorf("jarm: target must be a host:port string")
	}

	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("jarm: %w", err)
	}

	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("jarm: invalid port %q", portText)
	}

	state, err := networkDialers(options)
	if err != nil {
		return nil, err
	}

	host, err = networkHost(state, host)
	if err != nil {
		return nil, fmt.Errorf("jarm: %w", err)
	}

	target = net.JoinHostPort(host, portText)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	probes := gojarm.GetProbes(host, port)
	results := make([]string, 0, len(probes))

	for _, probe := range probes {
		conn, err := dialNetwork(ctx, state, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("jarm: dial target: %w", err)
		}

		// Each probe uses a fresh TCP connection and the scan's dial-time policy.
		err = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err == nil {
			_, err = conn.Write(gojarm.BuildProbe(probe))
		}

		var answer string

		if err == nil {
			buffer := make([]byte, 1484)
			_, _ = conn.Read(buffer)
			answer, _ = gojarm.ParseServerHello(buffer, probe)
		}

		_ = conn.Close()

		results = append(results, answer)
	}

	return gojarm.RawHashToFuzzyHash(strings.Join(results, ",")), nil
}
