package httpclientpool

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// newRedirectServer answers every request with a 302 whose Location is loc.
func newRedirectServer(t *testing.T, loc string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(server.Close)

	return server
}

// A Location that resolves to a hop the client cannot send must still be
// reported as the redirect it is: the 3xx, with its Location header, reaches
// the matchers and extractors, instead of the exchange failing with an error
// that carries no response.
func TestAnUnusableRedirectIsReportedAsTheRedirect(t *testing.T) {
	locations := []struct {
		name string
		loc  string
	}{
		// a scheme with no authority: resolves to a URL with no host
		{name: "scheme with no authority", loc: "https:127.0.0.1:1/x"},
		// a scheme on its own: resolves to a URL with no scheme and a host of "https:"
		{name: "scheme only", loc: "https:"},
		// a host with a scheme the client cannot speak: the empty-host check
		// passes, so only the scheme check stops it
		{name: "scheme the client cannot speak", loc: "ftp://127.0.0.1:1/x"},
		// a port with no host name: Host holds the port, so the check has to
		// read the host name or the hop is followed and the 3xx lost
		{name: "port with no host name", loc: "http://:80/x"},
	}

	for _, test := range locations {
		t.Run(test.name, func(t *testing.T) {
			server := newRedirectServer(t, test.loc)

			client := &http.Client{CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
			resp, err := client.Get(server.URL)
			if resp != nil {
				t.Cleanup(func() { _ = resp.Body.Close() })
			}

			require.NoError(t, err, "the redirect was dropped instead of reported")
			require.NotNil(t, resp)
			require.Equal(t, http.StatusFound, resp.StatusCode)
			require.Equal(t, test.loc, resp.Header.Get("Location"), "the Location is reported as it arrived")
		})
	}
}

// A redirect to a host name without a dot must keep its host when the URL is
// rebuilt: the parser reads "intranet" as a scheme, and a rebuilt URL with no
// host fails in the transport, which drops the 3xx that carried it.
func TestCheckMaxRedirectsKeepsASingleLabelHost(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://intranet/login", nil)
	require.NoError(t, err)

	require.NoError(t, checkMaxRedirects(req, []*http.Request{req}, 10))
	require.Equal(t, "intranet", req.URL.Host, "the rebuilt URL lost the host")
	require.Equal(t, "/login", req.URL.Path)
}

// The same rebuild still runs for a host it can read. The URL has to be one
// URL.String does not change: the rebuild is skipped for an encoded URL, and a
// path with a space is written as %20 by String, which would make this test
// pass without ever reaching the code it is about.
func TestCheckMaxRedirectsStillRebuildsANormalURL(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://intranet:8080/a", nil)
	require.NoError(t, err)

	// The host and the path are already what http.NewRequest set, so the URL is
	// checked by identity: this fails if the rebuild assignment is removed.
	original := req.URL
	require.NoError(t, checkMaxRedirects(req, []*http.Request{req}, 10))
	require.NotSame(t, original, req.URL, "the URL was not rebuilt")
	require.Equal(t, "intranet:8080", req.URL.Host)
	require.Equal(t, "/a", req.URL.Path)
}

// A Location net/http cannot parse is not a redirect policy's business: the
// client parses it before the policy runs and returns an error with no
// response, so the 3xx is lost. The transport keeps it for the caller, which is
// what makes the backslash shape of #9203 reportable at all.
func TestARedirectTheClientCannotParseIsKept(t *testing.T) {
	server := newRedirectServer(t, `\\127.0.0.1:1/x`)

	client := &http.Client{Transport: &connTrackingTransport{base: http.DefaultTransport}}
	ctx := WithRedirectFallback(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.Error(t, err, "the client cannot resolve this Location, so it fails the exchange")
	require.Nil(t, resp)

	kept := TakeRedirectFallback(ctx)
	require.NotNil(t, kept, "the response the server sent has to be kept")
	require.Equal(t, http.StatusFound, kept.StatusCode)
	require.Equal(t, `\\127.0.0.1:1/x`, kept.Header.Get("Location"))
	body, readErr := io.ReadAll(kept.Body)
	require.NoError(t, readErr)
	require.Empty(t, body)
	require.Nil(t, TakeRedirectFallback(ctx), "a second take has nothing left to report")
}

// A Location the client can resolve is left to the redirect policy, and nothing
// is kept, so the ordinary chain behaves exactly as it did.
func TestAResolvableRedirectIsNotKept(t *testing.T) {
	server := newRedirectServer(t, "/next")

	client := &http.Client{
		Transport:     &connTrackingTransport{base: http.DefaultTransport},
		CheckRedirect: makeCheckRedirectFunc(DontFollowRedirect, 10),
	}
	ctx := WithRedirectFallback(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Nil(t, TakeRedirectFallback(ctx))
}

// The fallback is opt-in: a request that carries no fallback context keeps
// net/http's behaviour, so an exchange whose Location does not parse fails with
// no response rather than being reported as the 3xx.
func TestARedirectFallbackIsOptIn(t *testing.T) {
	server := newRedirectServer(t, `\\127.0.0.1:1/x`)

	client := &http.Client{Transport: &connTrackingTransport{base: http.DefaultTransport}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := client.Do(req)
	if resp != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	require.ErrorContains(t, err, "failed to parse Location header")
	require.Nil(t, resp, "a request without the fallback context kept the 3xx")
}

// A resend cannot change a Location that does not parse, so a request whose 3xx
// is already held is not retried: the payload does not go out again and the
// backoff before it is not charged to the exchange the matchers read.
func TestARetryStopsOnceARedirectIsHeld(t *testing.T) {
	always := func(context.Context, *http.Response, error) (bool, error) { return true, nil }
	policy := stopRetryOnHeldRedirect(always)

	ctx := WithRedirectFallback(t.Context())
	require.False(t, HasRedirectFallback(ctx), "a fresh context holds no redirect")

	fallback, ok := ctx.Value(redirectFallbackKey{}).(*RedirectFallback)
	require.True(t, ok)
	fallback.resp = &http.Response{StatusCode: http.StatusFound} //nolint:bodyclose // no body to close

	require.True(t, HasRedirectFallback(ctx))
	retry, err := policy(ctx, nil, errors.New("failed to parse Location header"))
	require.NoError(t, err)
	require.False(t, retry, "a request whose redirect is already held was retried")

	retry, err = policy(t.Context(), nil, errors.New("connection reset"))
	require.NoError(t, err)
	require.True(t, retry, "a request with no held redirect keeps the client's retry policy")
}
