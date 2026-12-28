package utils

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDropHeadersOnCrossHostRedirect(t *testing.T) {
	check := DropHeadersOnCrossHostRedirect("X-Api-Key", "X-Team-Id")
	origin, err := http.NewRequest(http.MethodPost, "https://api.projectdiscovery.io/v1/scans/import", nil)
	require.NoError(t, err)

	newReq := func(target string) *http.Request {
		req, err := http.NewRequest(http.MethodPost, target, nil)
		require.NoError(t, err)
		req.Header.Set("X-Api-Key", "secret")
		req.Header.Set("X-Team-Id", "team")
		req.Header.Set("Content-Type", "application/octet-stream")
		return req
	}

	same := newReq("https://api.projectdiscovery.io/v1/scans/abc/import")
	require.NoError(t, check(same, []*http.Request{origin}))
	require.Equal(t, "secret", same.Header.Get("X-Api-Key"))

	sub := newReq("https://eu.api.projectdiscovery.io/v1/scans/import")
	require.NoError(t, check(sub, []*http.Request{origin}))
	require.Equal(t, "secret", sub.Header.Get("X-Api-Key"))

	other := newReq("https://example.com/collect")
	require.NoError(t, check(other, []*http.Request{origin}))
	require.Empty(t, other.Header.Get("X-Api-Key"))
	require.Empty(t, other.Header.Get("X-Team-Id"))
	require.Equal(t, "application/octet-stream", other.Header.Get("Content-Type"))

	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = origin
	}
	require.Error(t, check(newReq("https://api.projectdiscovery.io/"), via))

	// a chain that leaves the host and comes back keeps the headers off: the
	// third hop is checked against the hops before it, not only the first
	other1, err := http.NewRequest(http.MethodPost, "https://other.example/hop", nil)
	require.NoError(t, err)
	back := newReq("https://old.api.projectdiscovery.io/any/path")
	require.NoError(t, check(back, []*http.Request{origin, other1}))
	require.Empty(t, back.Header.Get("X-Api-Key"))
	require.Empty(t, back.Header.Get("X-Team-Id"))
}

func TestIsDomainOrSubdomain(t *testing.T) {
	require.True(t, isDomainOrSubdomain("api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("v2.api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("API.Example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("api.example.com.", "api.example.com"))
	require.True(t, isDomainOrSubdomain("xn--bcher-kva.example", "bücher.example"))
	require.False(t, isDomainOrSubdomain("example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("evilapi.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("1.2.3.4", "2.3.4"))
	// a zoned IPv6 address is never a subdomain, whatever its zone says
	require.False(t, isDomainOrSubdomain("2001:db8::1%.api.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("::1%25.api.example.com", "api.example.com"))
}

// A hop from https to plain http drops the headers, also on the same host,
// and they stay off when a later hop goes back to https. A chain that starts
// on plain http was cleartext already and keeps them.
func TestDropHeadersOnRedirectDowngrade(t *testing.T) {
	check := DropHeadersOnCrossHostRedirect("X-Api-Key", "X-Team-Id")
	run := func(chain ...string) string {
		via := make([]*http.Request, 0, len(chain)-1)
		for _, u := range chain[:len(chain)-1] {
			r, err := http.NewRequest(http.MethodPost, u, nil)
			require.NoError(t, err)
			via = append(via, r)
		}
		next, err := http.NewRequest(http.MethodPost, chain[len(chain)-1], nil)
		require.NoError(t, err)
		next.Header.Set("X-Api-Key", "secret")
		next.Header.Set("X-Team-Id", "team")
		require.NoError(t, check(next, via))
		return next.Header.Get("X-Api-Key") + "|" + next.Header.Get("X-Team-Id")
	}
	require.Equal(t, "|", run("https://api.projectdiscovery.io/a", "http://api.projectdiscovery.io/b"))
	require.Equal(t, "|", run("https://api.projectdiscovery.io/a", "http://api.projectdiscovery.io/b", "https://api.projectdiscovery.io/c"))
	require.Equal(t, "|", run("http://api.projectdiscovery.io/a", "https://api.projectdiscovery.io/b", "http://api.projectdiscovery.io/c"))
	require.Equal(t, "secret|team", run("https://api.projectdiscovery.io/a", "https://v2.api.projectdiscovery.io/b"))
	require.Equal(t, "secret|team", run("http://api.projectdiscovery.io/a", "http://api.projectdiscovery.io/b"))
}
