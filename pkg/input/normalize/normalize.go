// Package normalize collapses URLs that address the same resource onto one
// form, so a target list built by a crawler does not run every template several
// times over for what is effectively the same target.
//
// Only differences that cannot change the response are removed: host case, the
// absolute form of a hostname, the spelling of an IPv6 literal, the fragment
// (never sent to the server), a default port, a trailing slash, and well known
// tracking parameters. Path case is left alone, because paths are case
// sensitive on most servers.
package normalize

import (
	"net/netip"
	"strings"

	urlutil "github.com/projectdiscovery/utils/url"
)

// trackingParams are query keys added by ad and analytics platforms. They are
// echoed back at most and never select a different resource, so two URLs that
// differ only by these are the same target. The list is deliberately limited to
// vendor prefixed names: a generic key like "ref" or "id" can be functional.
var trackingParams = map[string]struct{}{
	"utm_source":   {},
	"utm_medium":   {},
	"utm_campaign": {},
	"utm_term":     {},
	"utm_content":  {},
	"utm_id":       {},
	"utm_reader":   {},
	"utm_name":     {},
	"gclid":        {},
	"gbraid":       {},
	"wbraid":       {},
	"dclid":        {},
	"fbclid":       {},
	"msclkid":      {},
	"mc_cid":       {},
	"mc_eid":       {},
	"igshid":       {},
	"twclid":       {},
	"ttclid":       {},
	"yclid":        {},
	"_ga":          {},
	"_gl":          {},
}

// IsTrackingParam reports whether a query key is a known tracking parameter.
func IsTrackingParam(key string) bool {
	_, ok := trackingParams[strings.ToLower(key)]
	return ok
}

// URL returns the canonical form of raw. A value that cannot be parsed, or that
// carries no host, is returned unchanged: the input provider accepts things
// that are not URLs at all, and guessing at those would lose targets.
func URL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}

	// The scheme is case insensitive per RFC 3986, but the parser rejects one
	// that is not lowercase, so fold it before handing the value over.
	if idx := strings.Index(trimmed, "://"); idx > 0 {
		trimmed = strings.ToLower(trimmed[:idx]) + trimmed[idx:]
	}

	parsed, err := urlutil.Parse(trimmed)
	if err != nil || parsed == nil || parsed.Host == "" {
		return raw
	}

	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = canonicalizeHost(strings.ToLower(parsed.Host))
	parsed.Fragment = ""

	if host, port, ok := splitHostPort(parsed.Host); ok && isDefaultPort(parsed.Scheme, port) {
		parsed.Host = host
	}

	stripTrackingParams(parsed)

	// The path keeps the form the target was written in. The parser decodes the
	// escapes into Path and keeps the original form in RawPath, while String()
	// writes the decoded Path: a decoded "%2F" would become a segment
	// separator and a decoded "%3F" a query, folding the target onto one the
	// server answers differently. The escaped form is what the collapsed URL
	// carries, so an escape survives the round trip.
	path := parsed.EscapedPath()
	// A trailing slash addresses the same resource as its absence for every
	// path but a path of slashes, where it is the path. Only one is dropped: a
	// server can tell "/a//" from "/a/", so trimming every trailing slash would
	// merge two targets that are not the same. A path made only of slashes
	// ("//") is left alone, since dropping one slash would collide with the
	// root.
	if len(path) > 1 && strings.HasSuffix(path, "/") && strings.Trim(path, "/") != "" {
		path = strings.TrimSuffix(path, "/")
	}
	// The root is the empty path: a request for "/" is a request for the origin,
	// and the parser hands "http://example.com" and "http://example.com/" over
	// as the same resource. Keeping the slash made the two spellings two
	// targets, and a scan ran both.
	if path == "/" {
		path = ""
	}
	path = canonicalizePath(path)
	parsed.Path = path
	parsed.RawPath = ""

	return parsed.String()
}

// canonicalizePath folds equivalent spellings of the same escaped path: the
// hex digits of an escape are case insensitive, and an escape of an unreserved
// character names the character itself. Escapes of reserved characters such as
// %2F and %3F stay escaped, since they are data and not a separator or query.
func canonicalizePath(path string) string {
	if !strings.Contains(path, "%") {
		return path
	}
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		if path[i] != '%' || i+2 >= len(path) {
			b.WriteByte(path[i])
			continue
		}
		hi, lo := hexValue(path[i+1]), hexValue(path[i+2])
		if hi < 0 || lo < 0 {
			b.WriteByte(path[i])
			continue
		}
		c := byte(hi<<4 | lo)
		if isUnreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[hi])
			b.WriteByte(upperHex[lo])
		}
		i += 2
	}
	return b.String()
}

const upperHex = "0123456789ABCDEF"

func hexValue(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func isUnreserved(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// stripTrackingParams removes known tracking keys, leaving every other
// parameter and its value untouched.
func stripTrackingParams(parsed *urlutil.URL) {
	if parsed.Params == nil || parsed.Params.IsEmpty() {
		return
	}
	// collected first: deleting while iterating would mutate the order under us
	var drop []string
	parsed.Params.Iterate(func(key string, _ []string) bool {
		if IsTrackingParam(key) {
			drop = append(drop, key)
		}
		return true
	})
	for _, key := range drop {
		parsed.Params.Del(key)
	}
	parsed.Update()
}

// splitHostPort separates a host and port, tolerating bracketed IPv6 literals.
// canonicalizeHost folds the spellings that name one host. An IPv6 literal is
// written in its compressed form, so "[0:0:0:0:0:0:0:1]" and "[::1]" name the
// same host. A hostname written with the root label, as in "example.com.",
// names the same host as the relative form, so the dot is dropped. A host that
// does not parse is left as it was written.
func canonicalizeHost(host string) string {
	hostPart, port, hasPort := splitHostPort(host)
	switch {
	case strings.HasPrefix(hostPart, "[") && strings.HasSuffix(hostPart, "]"):
		inner := hostPart[1 : len(hostPart)-1]
		// A link-local address can carry a zone. RFC 6874 writes it as %25 in a
		// URL, and the parser hands it over decoded, so it is split off before
		// the address is parsed and written back encoded: the raw form is not a
		// URL, and a canonical form has to parse again to the same value.
		zone := ""
		if idx := strings.IndexByte(inner, '%'); idx >= 0 {
			inner, zone = inner[:idx], inner[idx+1:]
		}
		if addr, err := netip.ParseAddr(inner); err == nil {
			hostPart = "[" + addr.String()
			if zone != "" {
				hostPart += "%25" + zone
			}
			hostPart += "]"
		}
	case strings.HasSuffix(hostPart, ".") && len(hostPart) > 1:
		hostPart = strings.TrimSuffix(hostPart, ".")
	}
	if !hasPort {
		return hostPart
	}
	return hostPart + ":" + port
}

func splitHostPort(host string) (string, string, bool) {
	if strings.HasPrefix(host, "[") {
		end := strings.LastIndex(host, "]")
		if end < 0 {
			return host, "", false
		}
		rest := host[end+1:]
		if !strings.HasPrefix(rest, ":") {
			return host, "", false
		}
		return host[:end+1], rest[1:], true
	}
	idx := strings.LastIndex(host, ":")
	if idx < 0 {
		return host, "", false
	}
	return host[:idx], host[idx+1:], true
}

// isDefaultPort reports whether port is the default for scheme. ws and wss are
// the websocket forms of http and https and share their ports, so a websocket
// target written with its default port is the same target as one without it.
func isDefaultPort(scheme, port string) bool {
	switch scheme {
	case "http", "ws":
		return port == "80"
	case "https", "wss":
		return port == "443"
	}
	return false
}

// isOriginDefaultPort is isDefaultPort for origin keys. Only http and https drop
// their default port there: {{RootURL}} keeps an explicit ws:80 or wss:443, so
// an origin key that dropped it would not match the value the template sees.
func isOriginDefaultPort(scheme, port string) bool {
	switch scheme {
	case "http":
		return port == "80"
	case "https":
		return port == "443"
	}
	return false
}

// Origin returns the scheme and host a URL addresses, which is what a template
// built only from {{RootURL}} resolves against. It returns "" when the value
// carries no host, so callers can fall back to treating the target as unique.
func Origin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if idx := strings.Index(trimmed, "://"); idx > 0 {
		trimmed = strings.ToLower(trimmed[:idx]) + trimmed[idx:]
	}
	parsed, err := urlutil.Parse(trimmed)
	if err != nil || parsed == nil || parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := canonicalizeHost(strings.ToLower(parsed.Host))
	if h, port, ok := splitHostPort(host); ok && isOriginDefaultPort(scheme, port) {
		host = h
	}
	if scheme == "" {
		return host
	}
	return scheme + "://" + host
}
