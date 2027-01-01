package utils

import (
	"fmt"
	"path"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	maputil "github.com/projectdiscovery/utils/maps"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/publicsuffix"
)

// KnownVariables are the variables that are known to input requests
var KnownVariables maputil.Map[KnownVariable, string]

func init() {
	KnownVariables = maputil.Map[KnownVariable, string]{
		BaseURL:  "BaseURL",
		RootURL:  "RootURL",
		Hostname: "Hostname",
		Host:     "Host",
		Port:     "Port",
		Path:     "Path",
		Query:    "Query",
		File:     "File",
		Scheme:   "Scheme",
		Input:    "Input",
		Fqdn:     "FQDN",
		Rdn:      "RDN",
		Dn:       "DN",
		Tld:      "TLD",
		Sd:       "SD",
	}
}

type KnownVariable uint16

const (
	BaseURL KnownVariable = iota
	RootURL
	Hostname
	Host
	Port
	Path
	Query
	File
	Scheme
	Input
	Fqdn
	Rdn
	Dn
	Tld
	Sd
)

// GenerateVariablesWithContextArgs will create default variables with context args
func GenerateVariablesWithContextArgs(input *contextargs.Context, trailingSlash bool) map[string]interface{} {
	parsed, err := parseTargetURL(input.MetaInput.Input)
	if err != nil {
		return nil
	}
	return GenerateVariables(parsed, trailingSlash, contextargs.GenerateVariables(input))
}

// GenerateDNSVariables from a dns name
// This function is used by dns and ssl protocol to generate variables
func GenerateDNSVariables(domain string) map[string]interface{} {
	domainName, sld, tld, trd, ok := splitDomain(domain)
	if !ok {
		return map[string]interface{}{"FQDN": domain}
	}

	dnsVariables := make(map[string]interface{})
	for k, v := range KnownVariables {
		switch k {
		case Fqdn:
			dnsVariables[v] = domain
		case Rdn:
			dnsVariables[v] = domainName
		case Dn:
			dnsVariables[v] = sld
		case Tld:
			dnsVariables[v] = tld
		case Sd:
			dnsVariables[v] = trd
		}
	}
	return dnsVariables
}

func splitDomain(domain string) (domainName, sld, tld, trd string, ok bool) {
	normalized := strings.TrimSuffix(domain, ".")
	domainName, err := publicsuffix.EffectiveTLDPlusOne(normalized)
	if err != nil {
		return "", "", "", "", false
	}

	tld, _ = publicsuffix.PublicSuffix(normalized)
	sld = strings.TrimSuffix(domainName, "."+tld)
	if sld == "" || sld == domainName {
		return "", "", "", "", false
	}

	trd = strings.TrimSuffix(normalized, "."+domainName)
	if trd == normalized {
		trd = ""
	}
	return domainName, sld, tld, trd, true
}

// GenerateVariables accepts string or *urlutil.URL object as input
// Returns the map of KnownVariables keys
// This function is used by http, headless, websocket, network and whois protocols to generate protocol variables
func GenerateVariables(input interface{}, removeTrailingSlash bool, additionalVars map[string]interface{}) map[string]interface{} {
	var vars = make(map[string]interface{})
	switch input := input.(type) {
	case string:
		parsed, err := parseTargetURL(input)
		if err != nil {
			return map[string]interface{}{KnownVariables[Input]: input, KnownVariables[Hostname]: input}
		}
		vars = generateVariables(parsed, removeTrailingSlash)
	case *urlutil.URL:
		vars = generateVariables(input, removeTrailingSlash)
	case urlutil.URL:
		vars = generateVariables(&input, removeTrailingSlash)
	default:
		// return a non-fatal error
		gologger.Error().Msgf("unknown type %T for input %v", input, input)
	}
	return generators.MergeMaps(vars, additionalVars)
}

// parseTargetURL parses a target URL.
//
// A target may spell its scheme in another case ("HTTP://host"), which the
// parser refuses, leaving every variable but Input and Hostname empty. The
// scheme is case-insensitive, so it is lower-cased and the target parsed again.
func parseTargetURL(input string) (*urlutil.URL, error) {
	parsed, err := urlutil.Parse(input)
	if err == nil {
		return parsed, nil
	}
	normalized, ok := LowerCaseScheme(input)
	if !ok {
		return nil, err
	}
	reparsed, reparseErr := urlutil.Parse(normalized)
	if reparseErr != nil {
		return nil, err
	}
	return reparsed, nil
}

// LowerCaseScheme returns input with a lower-case scheme, and whether it had a
// scheme to lower.
func LowerCaseScheme(input string) (string, bool) {
	idx := strings.Index(input, "://")
	if idx <= 0 {
		return input, false
	}
	scheme := input[:idx]
	lower := strings.ToLower(scheme)
	if scheme == lower {
		return input, false
	}
	return lower + input[idx:], true
}

func generateVariables(inputURL *urlutil.URL, removeTrailingSlash bool) map[string]interface{} {
	parsed := inputURL.Clone()
	parsed.Params = urlutil.NewOrderedParams()
	port := parsed.Port()
	if port == "" {
		switch parsed.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	escapedPath := parsed.EscapedPath()
	// A relative path keeps its escapes in Path, and RawPath is stale there, so
	// EscapedPath would escape the percent signs a second time.
	escapedURLPath := escapedPath
	if parsed.IsRelative {
		escapedURLPath = parsed.Path
		if escapedURLPath != "" && !strings.HasPrefix(escapedURLPath, "/") {
			escapedURLPath = "/" + escapedURLPath
		}
	}
	if removeTrailingSlash {
		// Trim the slash on the escaped path: the decoded path treats an
		// encoded %2F at the end as a trailing slash too and drops the escape.
		escapedPath = strings.TrimSuffix(escapedPath, "/")
		escapedURLPath = strings.TrimSuffix(escapedURLPath, "/")
	}
	escapedURL := escapedPathURL(parsed, escapedURLPath)
	requestPath := path.Dir(escapedPath)
	if requestPath == "." {
		requestPath = ""
	}

	base := path.Base(escapedPath)
	// the root path has no file name, and a target written without the slash
	// would otherwise give a different {{File}} than the same target with it
	if base == "." || base == "/" {
		base = ""
	}

	if parsed.Scheme == "ws" || parsed.Scheme == "wss" {
		if values := urlutil.GetParams(parsed.URL.Query()); len(values) > 0 {
			requestPath = escapedPath + "?" + values.Encode()
		}
	}
	knownVariables := make(map[string]interface{})
	for k, v := range KnownVariables {
		switch k {
		case BaseURL:
			knownVariables[v] = escapedURL
		case RootURL:
			if parsed.Scheme != "" {
				knownVariables[v] = fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
			} else {
				knownVariables[v] = parsed.Host
			}
		case Hostname:
			knownVariables[v] = parsed.Host
		case Host:
			knownVariables[v] = parsed.Hostname()
		case Port:
			knownVariables[v] = port
		case Path:
			knownVariables[v] = requestPath
		case Query:
			if queryParams := urlutil.GetParams(parsed.URL.Query()); len(queryParams) > 0 {
				knownVariables[v] = "?" + queryParams.Encode()
			} else {
				knownVariables[v] = ""
			}
		case File:
			knownVariables[v] = base
		case Scheme:
			knownVariables[v] = parsed.Scheme
		case Input:
			knownVariables[v] = escapedURL
		}
	}
	return generators.MergeMaps(knownVariables, GenerateDNSVariables(parsed.Hostname()))
}

// escapedPathURL returns u as a string with escapedPath as its path. The parser
// decodes a percent escape into Path, and the string is built from the decoded
// path, so a target written with %2F would go out as a segment separator and %3F
// as the start of a query: the request would not be the one the target names.
// {{BaseURL}} is what a template builds its request from, so the escape has to
// survive here.
func escapedPathURL(u *urlutil.URL, escapedPath string) string {
	// urlutil writes Path verbatim and appends only a non-empty Params and the
	// fragment, so the copy carries the escape and nothing else.
	withPath := u.Clone()
	withPath.Path = escapedPath
	withPath.RawPath = ""
	return withPath.String()
}
