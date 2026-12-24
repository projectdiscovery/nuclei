package utils

import (
	"errors"
	"net"
	"net/http"
	"strings"

	"golang.org/x/net/idna"
)

// DropHeadersOnCrossHostRedirect returns a CheckRedirect function that removes
// the named headers when a redirect leaves the host the request was first sent
// to. net/http copies every header to a redirect target and drops only
// Authorization, Cookie and the like when the host changes, so a credential in
// any other header, such as the cloud API key, would follow a redirect to
// another host. A redirect to the same host, or to a subdomain of it, keeps
// the headers, as net/http does for its own sensitive headers. After 10
// redirects it stops, as the default policy does.
func DropHeadersOnCrossHostRedirect(names ...string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if len(via) == 0 || req.URL == nil || via[0].URL == nil {
			return nil
		}
		if isDomainOrSubdomain(req.URL.Hostname(), via[0].URL.Hostname()) {
			return nil
		}
		for _, name := range names {
			req.Header.Del(name)
		}
		return nil
	}
}

// isDomainOrSubdomain reports whether sub is parent or a subdomain of it. An
// IP address has no subdomains.
func isDomainOrSubdomain(sub, parent string) bool {
	sub, parent = normalizeHost(sub), normalizeHost(parent)
	if sub == parent {
		return true
	}
	// net.ParseIP rejects an IPv6 address with a zone, and a zone such as
	// "::1%.api.example.com" would otherwise match by suffix, so a host with
	// ":" or "%" is never a subdomain, as in net/http
	if strings.ContainsAny(sub, ":%") || net.ParseIP(parent) != nil || net.ParseIP(sub) != nil {
		return false
	}
	return strings.HasSuffix(sub, "."+parent)
}

// normalizeHost lowercases host, drops one trailing root dot and converts an
// internationalized name to its ASCII form, so that equal names compare equal.
func normalizeHost(host string) string {
	// convert first, as net/http does before it dials: lowercasing first
	// turns U+0130 into "i", so a name net/http dials as xn--... would
	// compare equal to the request host
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
