package har

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func headerOf(t *testing.T, harJSON, name string) string {
	t.Helper()
	var value string
	require.NoError(t, New().Parse(strings.NewReader(harJSON), func(rr *types.RequestResponse) bool {
		req, err := rr.BuildRequest()
		require.NoError(t, err)
		value = req.Header.Get(name)
		return false
	}, "test.har"))
	return value
}

func rawOf(t *testing.T, harJSON string) string {
	t.Helper()
	var raw string
	require.NoError(t, New().Parse(strings.NewReader(harJSON), func(rr *types.RequestResponse) bool {
		raw = rr.Request.Raw
		return false
	}, "test.har"))
	return raw
}

// A capture that lists its cookies in request.cookies and writes no cookie
// header still sent them, so the replayed request has to carry them.
func TestHARCookiesFromTheCookiesArray(t *testing.T) {
	got := headerOf(t, `{"log":{"entries":[{"request":{"method":"GET","url":"https://a.test/p",
		"headers":[{"name":"Accept","value":"*/*"}],
		"cookies":[{"name":"session","value":"abc"},{"name":"theme","value":"dark"}]},
		"response":{"status":200}}]}}`, "Cookie")
	require.Equal(t, "session=abc; theme=dark", got)
}

// A cookie header the capture recorded is what went on the wire, so it is kept
// as it is instead of being rebuilt from the cookies array.
func TestHARCookieHeaderIsKept(t *testing.T) {
	got := headerOf(t, `{"log":{"entries":[{"request":{"method":"GET","url":"https://a.test/p",
		"headers":[{"name":"Cookie","value":"captured=1"}],
		"cookies":[{"name":"other","value":"2"}]},
		"response":{"status":200}}]}}`, "Cookie")
	require.Equal(t, "captured=1", got)
}

// A cookie value with a space in it is quoted the way a browser sends it.
func TestHARCookieValueIsQuoted(t *testing.T) {
	got := headerOf(t, `{"log":{"entries":[{"request":{"method":"GET","url":"https://a.test/p",
		"headers":[],
		"cookies":[{"name":"x","value":"a b"}]},
		"response":{"status":200}}]}}`, "Cookie")
	require.Equal(t, `x="a b"`, got)
}

// A cookie header the capture recorded with an empty value is still the header
// that went on the wire, so the array does not fill it in.
func TestHAREmptyCookieHeaderIsKept(t *testing.T) {
	raw := rawOf(t, `{"log":{"entries":[{"request":{"method":"GET","url":"https://a.test/p",
		"headers":[{"name":"cookie","value":""}],
		"cookies":[{"name":"session","value":"abc"}]},
		"response":{"status":200}}]}}`)
	require.NotContains(t, raw, "session=abc", "the recorded cookie header is the one that was sent")
}

// postData.text has no Content-Type of its own, so postData.mimeType fills in
// when the capture recorded no header, the same way it does for params.
func TestHARPostDataTextUsesMimeTypeWhenHeaderIsMissing(t *testing.T) {
	got := headerOf(t, `{"log":{"entries":[{"request":{"method":"POST","url":"https://a.test/p",
		"headers":[{"name":"Accept","value":"*/*"}],
		"postData":{"mimeType":"application/json","text":"{\"a\":1}"}},
		"response":{"status":200}}]}}`, "Content-Type")
	require.Equal(t, "application/json", got)
}

// RFC 6265 lets a cookie value carry surrounding double quotes, so a recorded
// value in that form is sent as captured instead of being sanitized.
func TestHARQuotedCookieValueIsKept(t *testing.T) {
	got := headerOf(t, `{"log":{"entries":[{"request":{"method":"GET","url":"https://a.test/p",
		"headers":[],
		"cookies":[{"name":"session","value":"\"abc\""}]},
		"response":{"status":200}}]}}`, "Cookie")
	require.Equal(t, `session="abc"`, got)
}
