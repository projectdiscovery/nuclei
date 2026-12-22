package component

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestCookieComponentKeepsEveryCookie(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://127.0.0.1", nil)
	require.NoError(t, err)
	req.Header.Set("Cookie", `sid=abc; consent={"ads":true}; name=José; path=a\b; theme="dark"; flag`)

	cookies := NewCookie()
	parsed, err := cookies.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)
	require.NoError(t, cookies.SetValue("sid", "abczz"))
	rebuilt, err := cookies.Rebuild()
	require.NoError(t, err)
	require.Equal(t, `sid=abczz; consent={"ads":true}; name=José; path=a\b; theme=dark; flag=`, rebuilt.Header.Get("Cookie"))
}
