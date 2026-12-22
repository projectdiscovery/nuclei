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

func TestCookiesAuthStrategyReplacesCookiesInDifferentlyCasedHeader(t *testing.T) {
	for _, key := range []string{"Cookie", "cookie", "COOKIE"} {
		t.Run(key, func(t *testing.T) {
			strategy := NewCookiesAuthStrategy(&Secret{
				Cookies: []Cookie{{Key: "session", Value: "new"}},
			})

			req, err := http.NewRequest(http.MethodGet, "https://example.com/app", nil)
			require.NoError(t, err)
			req.Header[key] = []string{"session=old; other=1"}

			strategy.Apply(req)

			require.Equal(t, []string{"other=1; session=new"}, req.Header.Values("Cookie"))
			require.Len(t, req.Header, 1)
			require.True(t, IsAuthCookie(req.Context(), "session"))
			require.False(t, IsAuthCookie(req.Context(), "other"))

			rr, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/app", nil)
			require.NoError(t, err)
			rr.Header[key] = []string{"session=old; other=1"}

			strategy.ApplyOnRR(rr)

			require.Equal(t, []string{"other=1; session=new"}, rr.Header.Values("Cookie"))
			require.Len(t, rr.Header, 1)
			require.True(t, IsAuthCookie(rr.Context(), "session"))
			require.False(t, IsAuthCookie(rr.Context(), "other"))
		})
	}
}

func TestCookiesAuthStrategyPreservesUnparsableCookies(t *testing.T) {
	strategy := NewCookiesAuthStrategy(&Secret{
		Cookies: []Cookie{{Key: "session", Value: "new"}},
	})

	req, err := http.NewRequest(http.MethodGet, "https://example.com/app", nil)
	require.NoError(t, err)
	req.Header.Set("Cookie", `data={"a":1}; session=old`)

	strategy.Apply(req)

	require.Equal(t, []string{`data={"a":1}; session=new`}, req.Header.Values("Cookie"))

	rr, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/app", nil)
	require.NoError(t, err)
	rr.Header.Set("Cookie", `data={"a":1}; session=old`)

	strategy.ApplyOnRR(rr)

	require.Equal(t, []string{`data={"a":1}; session=new`}, rr.Header.Values("Cookie"))
}

func TestCookiesAuthStrategyReplacesMultipleConfiguredCookies(t *testing.T) {
	strategy := NewCookiesAuthStrategy(&Secret{
		Cookies: []Cookie{
			{Key: "session", Value: "new"},
			{Key: "token", Value: "tok"},
		},
	})

	req, err := http.NewRequest(http.MethodGet, "https://example.com/app", nil)
	require.NoError(t, err)
	req.Header.Set("Cookie", "session=old; token=old; other=1")

	strategy.Apply(req)

	require.Equal(t, []string{"other=1; session=new; token=tok"}, req.Header.Values("Cookie"))
	require.True(t, IsAuthCookie(req.Context(), "session"))
	require.True(t, IsAuthCookie(req.Context(), "token"))
	require.False(t, IsAuthCookie(req.Context(), "other"))
}
