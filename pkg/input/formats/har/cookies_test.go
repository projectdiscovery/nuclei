package har

import (
	"net/http"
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

// A cookie value with a separator in it is quoted the way a browser sends it.
func TestHARCookieValueIsQuoted(t *testing.T) {
	expected := (&http.Cookie{Name: "x", Value: "a;b"}).String()
	got := headerOf(t, `{"log":{"entries":[{"request":{"method":"GET","url":"https://a.test/p",
		"headers":[],
		"cookies":[{"name":"x","value":"a;b"}]},
		"response":{"status":200}}]}}`, "Cookie")
	require.Equal(t, expected, got)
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
