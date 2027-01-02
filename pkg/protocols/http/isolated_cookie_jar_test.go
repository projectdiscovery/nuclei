package http

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsolatedCookieJarTombstoneAcrossSchemeChange(t *testing.T) {
	t.Parallel()

	base, err := cookiejar.New(nil)
	require.NoError(t, err)

	httpURL, err := url.Parse("http://example.com/")
	require.NoError(t, err)
	httpsURL, err := url.Parse("https://example.com/")
	require.NoError(t, err)

	base.SetCookies(httpURL, []*http.Cookie{{Name: "sid", Value: "old", Path: "/"}})

	iso, err := newIsolatedCookieJar(base)
	require.NoError(t, err)

	// HTTPS response replaces sid with a Secure cookie.
	iso.SetCookies(httpsURL, []*http.Cookie{{Name: "sid", Value: "new", Path: "/", Secure: true}})

	// HTTPS sees the new value.
	httpsCookies := iso.Cookies(httpsURL)
	require.Len(t, httpsCookies, 1)
	require.Equal(t, "sid", httpsCookies[0].Name)
	require.Equal(t, "new", httpsCookies[0].Value)

	// HTTP must not leak the old non-Secure parent value or send the Secure replacement.
	httpCookies := iso.Cookies(httpURL)
	require.Empty(t, httpCookies)
}

func TestIsolatedCookieJarSuppressionPreservesDistinctPath(t *testing.T) {
	t.Parallel()

	base, err := cookiejar.New(nil)
	require.NoError(t, err)

	appURL, err := url.Parse("http://example.com/app/check")
	require.NoError(t, err)
	rootURL, err := url.Parse("http://example.com/")
	require.NoError(t, err)

	base.SetCookies(appURL, []*http.Cookie{{Name: "sid", Value: "auth", Path: "/app"}})

	iso, err := newIsolatedCookieJar(base)
	require.NoError(t, err)

	// Deleting sid at Path=/ must not suppress the unrelated Path=/app cookie.
	iso.SetCookies(rootURL, []*http.Cookie{{Name: "sid", Value: "", Path: "/", MaxAge: -1}})

	got := iso.Cookies(appURL)
	require.Len(t, got, 1)
	require.Equal(t, "sid", got[0].Name)
	require.Equal(t, "auth", got[0].Value)
}

func TestIsolatedCookieJarSuppressesOnlyMatchingPathWhenBothExist(t *testing.T) {
	t.Parallel()

	base, err := cookiejar.New(nil)
	require.NoError(t, err)

	appURL, err := url.Parse("http://example.com/app/check")
	require.NoError(t, err)
	rootURL, err := url.Parse("http://example.com/")
	require.NoError(t, err)

	base.SetCookies(rootURL, []*http.Cookie{{Name: "sid", Value: "root", Path: "/"}})
	base.SetCookies(appURL, []*http.Cookie{{Name: "sid", Value: "app", Path: "/app"}})

	iso, err := newIsolatedCookieJar(base)
	require.NoError(t, err)

	// Delete only the Path=/ cookie.
	iso.SetCookies(rootURL, []*http.Cookie{{Name: "sid", Value: "", Path: "/", MaxAge: -1}})

	got := iso.Cookies(appURL)
	require.Len(t, got, 1)
	require.Equal(t, "sid", got[0].Name)
	require.Equal(t, "app", got[0].Value)
}
