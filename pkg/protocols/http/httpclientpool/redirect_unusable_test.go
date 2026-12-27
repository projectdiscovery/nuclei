package httpclientpool

import (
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

// A Location that does not parse at all is not a hop the redirect callback ever
// sees: net/http parses the header before it calls the callback, so the error
// comes back with no response. Reporting that 3xx would take a second request
// with redirects turned off, which this does not do; the test pins the gap so a
// change of behaviour here is deliberate.
func TestARedirectLocationThatDoesNotParseIsStillDropped(t *testing.T) {
	server := newRedirectServer(t, `\\127.0.0.1:1/x`)

	client := &http.Client{CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
	resp, err := client.Get(server.URL)
	if resp != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}

	require.ErrorContains(t, err, "failed to parse Location header")
	require.Nil(t, resp)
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

// The same rebuild still runs for a host it can read.
func TestCheckMaxRedirectsStillRebuildsANormalURL(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://intranet:8080/a b", nil)
	require.NoError(t, err)

	require.NoError(t, checkMaxRedirects(req, []*http.Request{req}, 10))
	require.Equal(t, "intranet:8080", req.URL.Host)
}
