package authx

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestCookiesAuthStrategyReplacesExistingCookies(t *testing.T) {
	strategy := NewCookiesAuthStrategy(&Secret{
		Cookies: []Cookie{{Key: "session", Value: "new"}},
	})

	req, err := http.NewRequest(http.MethodGet, "https://example.com/app", nil)
	require.NoError(t, err)
	req.Header.Add("Cookie", "session=old1; other=1; session=old2")

	strategy.Apply(req)

	cookies := req.Cookies()
	require.Len(t, cookies, 2)
	require.Equal(t, "other", cookies[0].Name)
	require.Equal(t, "1", cookies[0].Value)
	require.Equal(t, "session", cookies[1].Name)
	require.Equal(t, "new", cookies[1].Value)
	require.True(t, IsAuthCookie(req.Context(), "session"))
	require.False(t, IsAuthCookie(req.Context(), "other"))
}

func TestCookiesAuthStrategyReplacesDuplicateCookiesRetryable(t *testing.T) {
	strategy := NewCookiesAuthStrategy(&Secret{
		Cookies: []Cookie{{Key: "session", Value: "new"}},
	})

	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/app", nil)
	require.NoError(t, err)
	req.Header.Add("Cookie", "session=old1; other=1")
	req.Header.Add("Cookie", "session=old2")

	strategy.ApplyOnRR(req)

	cookies := req.Cookies()
	require.Len(t, cookies, 2)
	require.Equal(t, "other", cookies[0].Name)
	require.Equal(t, "1", cookies[0].Value)
	require.Equal(t, "session", cookies[1].Name)
	require.Equal(t, "new", cookies[1].Value)
	require.True(t, IsAuthCookie(req.Context(), "session"))
}

func TestCookiesAuthStrategyAddsMissingCookies(t *testing.T) {
	strategy := NewCookiesAuthStrategy(&Secret{
		Cookies: []Cookie{{Key: "session", Value: "new"}},
	})

	req, err := http.NewRequest(http.MethodGet, "https://example.com/app", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "other", Value: "1"})

	strategy.Apply(req)

	cookies := req.Cookies()
	require.Len(t, cookies, 2)
	require.Equal(t, "other", cookies[0].Name)
	require.Equal(t, "1", cookies[0].Value)
	require.Equal(t, "session", cookies[1].Name)
	require.Equal(t, "new", cookies[1].Value)
}
