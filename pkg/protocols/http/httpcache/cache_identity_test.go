package httpcache

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// identityServer answers a request carrying X-Api-Key with the authenticated
// view and every other request with the anonymous one, and marks both
// cacheable.
func identityServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		if r.Header.Get("X-Api-Key") != "" {
			_, _ = fmt.Fprint(w, "authenticated view")
			return
		}
		_, _ = fmt.Fprint(w, "anonymous view")
	}))
	t.Cleanup(server.Close)

	return server, &hits
}

func requestWithKey(t *testing.T, rt http.RoundTripper, url, key string) string {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("X-Api-Key", key)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, len("authenticated view"))
	n, err := resp.Body.Read(body)
	_ = resp.Body.Close()
	if err != nil && n == 0 {
		t.Fatal(err)
	}

	return string(body[:n])
}

// TestCacheDoesNotServeAcrossAHeaderItCannotKey pins both directions of the
// leak the URL-only key allows: a response fetched with a credential carried in
// a header the cache does not key on must not answer a request without that
// header, and a response fetched without it must not answer a request with it.
func TestCacheDoesNotServeAcrossAHeaderItCannotKey(t *testing.T) {
	t.Run("a credentialed response does not answer a plain request", func(t *testing.T) {
		server, hits := identityServer(t)

		c := openCache(filepath.Join(t.TempDir(), "snapshot"))
		rt := newCachingTransport(c, &countingTransport{next: server.Client().Transport})

		if body := requestWithKey(t, rt, server.URL+"/account", "SECRET"); body != "authenticated view" {
			t.Fatalf("first body = %q, want the authenticated view", body)
		}
		if body := requestWithKey(t, rt, server.URL+"/account", ""); body != "anonymous view" {
			t.Fatalf("a request without the key was answered %q, want the anonymous view: the authenticated response was served across the credential", body)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("the origin saw %d requests, want 2: the plain request was answered from the cache", got)
		}
	})

	t.Run("a plain response does not answer a credentialed request", func(t *testing.T) {
		server, hits := identityServer(t)

		c := openCache(filepath.Join(t.TempDir(), "snapshot"))
		rt := newCachingTransport(c, &countingTransport{next: server.Client().Transport})

		if body := requestWithKey(t, rt, server.URL+"/account", ""); body != "anonymous view" {
			t.Fatalf("first body = %q, want the anonymous view", body)
		}
		if body := requestWithKey(t, rt, server.URL+"/account", "SECRET"); body != "authenticated view" {
			t.Fatalf("the credentialed request was answered %q, want the authenticated view: the anonymous response was served across the credential", body)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("the origin saw %d requests, want 2: the credentialed request was answered from the cache", got)
		}
	})
}

// BenchmarkCarriesIdentity measures the per-request cost of the bypass check
// on a request whose headers are all keyless, and on one that carries a
// credential of its own.
func BenchmarkCarriesIdentity(b *testing.B) {
	plain := func() *http.Request {
		req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.Header.Set("User-Agent", "nuclei")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set("Connection", "close")
		return req
	}
	keyed := func() *http.Request {
		req := plain()
		req.Header.Set("X-Api-Key", "SECRET")
		return req
	}

	for _, tc := range []struct {
		name string
		req  func() *http.Request
	}{{"keyless", plain}, {"credentialed", keyed}} {
		b.Run(tc.name, func(b *testing.B) {
			req := tc.req()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				carriesIdentity(req)
			}
		})
	}
}

// TestCacheKeysTheHostHeaderOnTheURL pins that the Host header nuclei sets on
// every request does not disable the cache, while a Host that names another
// site does: a vhost request is answered by a different site for the same URL.
func TestCacheKeysTheHostHeaderOnTheURL(t *testing.T) {
	server, hits := identityServer(t)

	withHost := func(rt http.RoundTripper, url, host string) string {
		t.Helper()

		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Host", host)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body := make([]byte, 64)
		n, _ := resp.Body.Read(body)
		_ = resp.Body.Close()

		return string(body[:n])
	}

	t.Run("a Host that matches the URL still caches", func(t *testing.T) {
		c := openCache(filepath.Join(t.TempDir(), "snapshot"))
		rt := newCachingTransport(c, &countingTransport{next: server.Client().Transport})

		withHost(rt, server.URL+"/x", strings.TrimPrefix(server.URL, "http://"))
		withHost(rt, server.URL+"/x", strings.TrimPrefix(server.URL, "http://"))

		if got := hits.Load(); got != 1 {
			t.Fatalf("the origin saw %d requests, want 1: a matching Host header must not disable the cache", got)
		}
	})

	t.Run("a Host naming another site bypasses", func(t *testing.T) {
		var other atomic.Int32
		c := openCache(filepath.Join(t.TempDir(), "snapshot"))
		rt := newCachingTransport(c, &countingTransport{next: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			other.Add(1)
			return server.Client().Transport.RoundTrip(req)
		})})

		withHost(rt, server.URL+"/y", "vhost.example")
		withHost(rt, server.URL+"/y", "vhost.example")

		if got := other.Load(); got != 2 {
			t.Fatalf("the origin saw %d requests, want 2: a vhost Host header must bypass the cache", got)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
