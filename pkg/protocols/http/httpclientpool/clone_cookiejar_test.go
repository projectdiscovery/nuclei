package httpclientpool

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// newTestJar returns a cookie jar of the kind the pool holds on a connection
// configuration.
func newTestJar(t *testing.T) *cookiejar.Jar {
	t.Helper()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return jar
}

// testURL is the origin the tests set cookies for.
func testURL(t *testing.T) *url.URL {
	t.Helper()

	parsed, err := url.Parse("https://example.com/")
	require.NoError(t, err)
	return parsed
}

// TestCloneSharesTheCookieJar covers what a clone is for: the request that
// clones a configuration keeps using the scan's cookies. The clone has to hold
// the same jar, not a copy of it - a copy is a second jar over the same entries
// map with a mutex of its own, so the two write that map without excluding each
// other, and clones are made per request on the @timeout, @tls-sni and active
// jar paths.
func TestCloneSharesTheCookieJar(t *testing.T) {
	jar := newTestJar(t)
	configuration := &Configuration{Connection: &ConnectionConfiguration{}}
	configuration.Connection.SetCookieJar(jar)

	clone := configuration.Clone()
	require.NotNil(t, clone.Connection)

	cloneJar := clone.Connection.GetCookieJar()
	require.NotNil(t, cloneJar, "the clone lost the cookie jar")
	require.Same(t, jar, cloneJar, "the clone holds a copy of the cookie jar instead of the jar itself")

	u := testURL(t)
	jar.SetCookies(u, []*http.Cookie{{Name: "from-original", Value: "1"}})
	cloneJar.SetCookies(u, []*http.Cookie{{Name: "from-clone", Value: "1"}})

	names := map[string]bool{}
	for _, cookie := range jar.Cookies(u) {
		names[cookie.Name] = true
	}
	require.True(t, names["from-original"], "the original lost its own cookie")
	require.True(t, names["from-clone"], "the clone's cookie did not reach the original")
}

// TestCloneSharesTheJarUnderConcurrentUse drives both jars at once the way two
// requests of one scan do. The cookies of both have to survive, which they only
// do when the two go through one jar.
func TestCloneSharesTheJarUnderConcurrentUse(t *testing.T) {
	jar := newTestJar(t)
	configuration := &Configuration{Connection: &ConnectionConfiguration{}}
	configuration.Connection.SetCookieJar(jar)
	cloneJar := configuration.Clone().Connection.GetCookieJar()
	require.NotNil(t, cloneJar)

	const writes = 32
	u := testURL(t)
	var wg sync.WaitGroup
	for i := 0; i < writes; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			jar.SetCookies(u, []*http.Cookie{{Name: fmt.Sprintf("original-%d", i), Value: "1"}})
			_ = jar.Cookies(u)
		}(i)
		go func(i int) {
			defer wg.Done()
			cloneJar.SetCookies(u, []*http.Cookie{{Name: fmt.Sprintf("clone-%d", i), Value: "1"}})
			_ = cloneJar.Cookies(u)
		}(i)
	}
	wg.Wait()

	require.Len(t, jar.Cookies(u), writes*2, "a cookie written through one jar was lost")
}

// TestCloneKeepsTheConnectionSettings covers the fields a clone does have to
// copy: the connection flags and the isolated jar the request overrides.
func TestCloneKeepsTheConnectionSettings(t *testing.T) {
	isolated := newTestJar(t)
	configuration := &Configuration{
		Threads:               7,
		MaxRedirects:          3,
		NoTimeout:             true,
		NoChainTimeout:        true,
		DisableCookie:         true,
		DisableHTTPCache:      true,
		RedirectFlow:          FollowSameHostRedirect,
		ResponseHeaderTimeout: 3 * time.Second,
		Connection: &ConnectionConfiguration{
			DisableKeepAlive: true,
			CustomMaxTimeout: 2 * time.Second,
		},
	}
	configuration.Connection.SetIsolatedCookieJar(isolated)

	clone := configuration.Clone()

	require.Equal(t, 7, clone.Threads)
	require.Equal(t, 3, clone.MaxRedirects)
	require.True(t, clone.NoTimeout)
	require.True(t, clone.NoChainTimeout)
	require.True(t, clone.DisableCookie)
	require.True(t, clone.DisableHTTPCache)
	require.Equal(t, FollowSameHostRedirect, clone.RedirectFlow)
	require.Equal(t, 3*time.Second, clone.ResponseHeaderTimeout)
	require.True(t, clone.Connection.DisableKeepAlive)
	require.Equal(t, 2*time.Second, clone.Connection.CustomMaxTimeout)
	require.Same(t, isolated, clone.Connection.GetActiveCookieJar(), "the clone lost the isolated jar")
	require.Equal(t, configuration.Hash(), clone.Hash(), "a clone has to key the same pooled client")
}

// TestCloneWithoutAConnection covers a configuration that carries no connection
// settings: cloning it must not invent one.
func TestCloneWithoutAConnection(t *testing.T) {
	configuration := &Configuration{Threads: 2}

	clone := configuration.Clone()

	require.Equal(t, 2, clone.Threads)
	require.Nil(t, clone.Connection)
}
