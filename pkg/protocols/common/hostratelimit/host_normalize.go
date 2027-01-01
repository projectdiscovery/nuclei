package hostratelimit

import (
	"net"
	"net/netip"
	"strings"

	urlutil "github.com/projectdiscovery/utils/url"
)

// NormalizeHostPort extracts and normalizes "hostname:port" from a URL or
// host[:port] string. Default ports (80/443) are derived from the scheme when
// missing. It is shared by the per-host rate limit pool and the HTTP-to-HTTPS
// port tracker so that both group entries by the same key. A host name loses
// one trailing dot, the fully qualified spelling of the same name, so a target
// list holding both draws one per-host budget.
func NormalizeHostPort(rawURL string) string {
	return normalizeHostPort(rawURL, true)
}

// NormalizeHostPortExact is NormalizeHostPort without that fold: the trailing
// dot stays, so the two spellings get two keys. A caller that drops a target for
// the rest of the scan has to use it. The dialer resolves a name with a trailing
// dot as absolute and does not apply the search domains to it, so with
// system-resolvers and a search domain configured, "service" and "service." can
// be two different endpoints, and a failure at one must not skip the other.
func NormalizeHostPortExact(rawURL string) string {
	return normalizeHostPort(rawURL, false)
}

func normalizeHostPort(rawURL string, foldFQDN bool) string {
	if rawURL == "" {
		return ""
	}

	parsed, err := urlutil.Parse(rawURL)
	if err != nil {
		// If parsing fails, try to extract host:port manually
		return extractHostPort(rawURL, foldFQDN)
	}

	// The host is case insensitive: the same target written in two ways has to
	// land in one bucket, or each spelling gets its own rate. The scheme needs
	// no lowering here, net/url has already done it.
	scheme := parsed.Scheme
	if scheme == "" {
		scheme = "http"
	}

	// Extract just the hostname (without port) and port separately
	hostname := parsed.Hostname()
	if hostname == "" {
		// Fallback: try to extract from Host field
		host := parsed.Host
		if host != "" {
			// Split host:port if port is present
			if h, _, err := net.SplitHostPort(host); err == nil {
				hostname = h
			} else {
				hostname = host
			}
		}
	}

	if hostname == "" {
		return extractHostPort(rawURL, foldFQDN)
	}

	port := parsed.Port()
	if port == "" {
		port = defaultPort(scheme)
	}

	// Return just hostname:port (no scheme prefix), with the brackets an IPv6
	// host needs so the key is unambiguous. The parser has already decoded the
	// zone separator, so only the brackets and the case are left to normalize.
	return net.JoinHostPort(lowerHost(trimHostBrackets(hostname), foldFQDN), port)
}

// canonicalHost turns a host read from raw URL text into the form the key uses:
// no brackets, the zone separator decoded and a lower case address. It is not
// for a host the URL parser returned: that one is already decoded, and decoding
// it again would turn the zone "25Eth0" into "Eth0".
func canonicalHost(host string, foldFQDN bool) string {
	return lowerHost(unescapeZone(trimHostBrackets(host)), foldFQDN)
}

// lowerHost puts a host into the form the key uses. The zone of an IPv6 link
// local address starts at the first "%" and is an interface name, which is case
// sensitive and may itself contain a percent sign, so it is kept as written.
// An IPv6 address is printed in the RFC 5952 form, lower case, compressed and
// without leading zeros, so that two spellings of one address do not become
// two buckets. A host name is lowercased, and loses one trailing dot when
// foldFQDN says so: the fully qualified spelling then shares the bare name's
// bucket instead of drawing a second per-host budget.
func lowerHost(host string, foldFQDN bool) string {
	addr, zone := host, ""
	if i := strings.IndexByte(host, '%'); i >= 0 {
		addr, zone = host[:i], host[i:]
	}
	if parsed, err := netip.ParseAddr(addr); err == nil {
		return parsed.String() + zone
	}
	// A lone "." is not a host, so it is kept rather than becoming an empty name.
	if foldFQDN && len(addr) > 1 {
		addr = strings.TrimSuffix(addr, ".")
	}
	return strings.ToLower(addr) + zone
}

// unescapeZone turns the "%25" that a URL uses for the zone separator back into
// the percent sign the URL parser decodes, so that an escaped and an unescaped
// spelling of one address do not become two keys.
func unescapeZone(host string) string {
	return strings.ReplaceAll(host, "%25", "%")
}

// trimHostBrackets removes the brackets an IPv6 literal carries in a URL, so
// that net.JoinHostPort can add them back once instead of bracketing twice.
func trimHostBrackets(host string) string {
	if len(host) > 1 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// extractHostPort attempts to extract host:port from a string when URL parsing fails
func extractHostPort(s string, foldFQDN bool) string {
	original := s
	scheme := "http"

	// Remove scheme prefix if present, in any case
	lower := strings.ToLower(s)
	for _, candidate := range []string{"wss://", "ws://", "https://", "http://"} {
		if strings.HasPrefix(lower, candidate) {
			s = s[len(candidate):]
			scheme = strings.TrimSuffix(candidate, "://")
			break
		}
	}

	// Extract up to first /, ?, #, space, or newline (path/query/fragment separator)
	if idx := strings.IndexAny(s, "/?# \n\r\t"); idx != -1 {
		s = s[:idx]
	}

	// Credentials are not part of the host: the key is the bucket for the host,
	// and a password must never end up in it.
	if _, host, ok := strings.CutLast(s, "@"); ok {
		s = host
	}

	if s == "" {
		return original // Return original if we can't extract anything
	}

	// Validate and split host:port
	host, port, err := net.SplitHostPort(s)
	if err == nil {
		// Valid host:port format
		if port == "" {
			port = defaultPort(scheme)
		}
		// Return just host:port (no scheme prefix)
		return net.JoinHostPort(canonicalHost(host, foldFQDN), port)
	}

	return net.JoinHostPort(canonicalHost(s, foldFQDN), defaultPort(scheme))
}

func defaultPort(scheme string) string {
	if scheme == "https" || scheme == "wss" {
		return "443"
	}
	return "80"
}
