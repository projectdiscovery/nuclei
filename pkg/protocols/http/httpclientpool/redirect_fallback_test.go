package httpclientpool

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// aRedirectResponse builds the response a server sends for a redirect whose
// Location the client cannot parse, with body as its body.
func aRedirectResponse(status int, location string, body string) *http.Response {
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/start", nil)
	return &http.Response{
		Status:     http.StatusText(status),
		StatusCode: status,
		Header:     http.Header{"Location": []string{location}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

// Only the codes the client follows are exchanges it is about to fail on: a 300
// comes back to the caller with its response, so it is not kept as a fallback.
func TestARedirectTheClientDoesNotFollowIsNotKept(t *testing.T) {
	for _, status := range []int{http.StatusMultipleChoices, http.StatusNotModified, http.StatusUseProxy} {
		ctx := WithRedirectFallback(t.Context())
		req, _ := http.NewRequest(http.MethodGet, "https://example.com/start", nil)
		req = req.WithContext(ctx)

		captureUnresolvableRedirect(req, aRedirectResponse(status, "http://[::1", "body"))

		require.Nil(t, TakeRedirectFallback(ctx), "a %d was kept as a fallback", status)
	}
}

// The status and the headers are what a scan reads from a redirect: a body over
// the cap, or one cut by a read error, must not lose the 3xx.
func TestARedirectWithAnOversizedBodyIsStillKept(t *testing.T) {
	ctx := WithRedirectFallback(t.Context())
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/start", nil)
	req = req.WithContext(ctx)

	captureUnresolvableRedirect(req, aRedirectResponse(http.StatusFound, "http://[::1", strings.Repeat("a", maxRedirectFallbackBody+64)))

	kept := TakeRedirectFallback(ctx)
	require.NotNil(t, kept)
	require.Equal(t, http.StatusFound, kept.StatusCode)
	require.Equal(t, "http://[::1", kept.Header.Get("Location"))
	body, err := io.ReadAll(kept.Body)
	require.NoError(t, err)
	require.Len(t, body, maxRedirectFallbackBody)
}
