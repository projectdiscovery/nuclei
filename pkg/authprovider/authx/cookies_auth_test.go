package authx

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestCookieAppliesToRequest_Scope(t *testing.T) {
	t.Run("unscoped cookies always apply", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, "https://app.example.com/dashboard", nil)
		require.True(t, cookieAppliesToRequest(Cookie{Key: "s", Value: "1"}, req.URL))
	})

	t.Run("domain and path filter", func(t *testing.T) {
		c := Cookie{Key: "s", Value: "1", Domain: ".example.com", Path: "/app"}
		ok, _ := http.NewRequest(http.MethodGet, "https://api.example.com/app/x", nil)
		badHost, _ := http.NewRequest(http.MethodGet, "https://evil.com/app", nil)
		badPath, _ := http.NewRequest(http.MethodGet, "https://api.example.com/other", nil)
		require.True(t, cookieAppliesToRequest(c, ok.URL))
		require.False(t, cookieAppliesToRequest(c, badHost.URL))
		require.False(t, cookieAppliesToRequest(c, badPath.URL))
	})

	t.Run("secure cookies skip http", func(t *testing.T) {
		c := Cookie{Key: "s", Value: "1", Secure: true}
		httpsReq, _ := http.NewRequest(http.MethodGet, "https://app.example.com/", nil)
		httpReq, _ := http.NewRequest(http.MethodGet, "http://app.example.com/", nil)
		require.True(t, cookieAppliesToRequest(c, httpsReq.URL))
		require.False(t, cookieAppliesToRequest(c, httpReq.URL))
	})
}

func TestCookiesAuthStrategy_PreservesScopedCookies(t *testing.T) {
	s := NewCookiesAuthStrategy(&Secret{
		Cookies: []Cookie{
			{Key: "session", Value: "app", Domain: "app.example.com", Path: "/"},
			{Key: "session", Value: "idp", Domain: "login.example.com", Path: "/"},
			{Key: "csrf", Value: "x", Domain: "app.example.com", Path: "/login"},
		},
	})

	appReq, _ := http.NewRequest(http.MethodGet, "https://app.example.com/dashboard", nil)
	s.Apply(appReq)
	got := map[string]string{}
	for _, c := range appReq.Cookies() {
		got[c.Name] = c.Value
	}
	require.Equal(t, "app", got["session"], "app-scoped session must apply")
	require.NotContains(t, got, "csrf", "login-path csrf must not apply to /dashboard")

	idpReq, _ := http.NewRequest(http.MethodGet, "https://login.example.com/", nil)
	s.Apply(idpReq)
	got = map[string]string{}
	for _, c := range idpReq.Cookies() {
		got[c.Name] = c.Value
	}
	require.Equal(t, "idp", got["session"], "idp-scoped session must apply on idp host")
}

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

func TestCookiesAuthStrategyKeepsExistingCookieWhenConfiguredCookieOutOfScope(t *testing.T) {
	strategy := NewCookiesAuthStrategy(&Secret{
		Cookies: []Cookie{{Key: "session", Value: "idp", Domain: "login.example.com"}},
	})

	req, err := http.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	require.NoError(t, err)
	req.Header.Set("Cookie", "session=old; other=1")

	strategy.Apply(req)

	require.Equal(t, []string{"session=old; other=1"}, req.Header.Values("Cookie"))
	require.False(t, IsAuthCookie(req.Context(), "session"))

	rr, err := retryablehttp.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	require.NoError(t, err)
	rr.Header.Set("Cookie", "session=old; other=1")

	strategy.ApplyOnRR(rr)

	require.Equal(t, []string{"session=old; other=1"}, rr.Header.Values("Cookie"))
	require.False(t, IsAuthCookie(rr.Context(), "session"))
}
