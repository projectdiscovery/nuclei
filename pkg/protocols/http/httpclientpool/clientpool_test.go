package httpclientpool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestNormalizeHostParsedURLs(t *testing.T) {
	// url.Parse decodes the RFC 6874 "%25" zone separator to a bare "%" in
	// u.Host, so normalization must preserve the zone after a literal '%'.
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"ipv6 zone non-default port", "http://[fe80::1%25ETH0]:8080/", "[fe80::1%ETH0]:8080"},
		{"ipv6 zone default port", "http://[fe80::1%25ETH0]:80/", "[fe80::1%ETH0]"},
		{"ipv6 zone no port", "http://[fe80::1%25eth0]/", "[fe80::1%eth0]"},
		{"unicode host", "http://BÜCHER.de/", "xn--bcher-kva.de"},
		{"unicode host default port", "http://bücher.de:80/", "xn--bcher-kva.de"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.raw)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", tt.raw, err)
			}
			if got := normalizeHost(u); got != tt.want {
				t.Errorf("normalizeHost(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
	// Zones are case-sensitive interfaces: differing zone case means a
	// different host even when the address matches.
	zoneA, _ := url.Parse("http://[fe80::1%25ETH0]:8080/")
	zoneB, _ := url.Parse("http://[fe80::1%25eth0]:8080/")
	if normalizeHost(zoneA) == normalizeHost(zoneB) {
		t.Errorf("zones ETH0 and eth0 normalized to the same host %q", normalizeHost(zoneA))
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		name   string
		scheme string
		host   string
		want   string
	}{
		// No port
		{"http no port", "http", "example.com", "example.com"},
		{"https no port", "https", "example.com", "example.com"},

		// Default ports stripped
		{"http default port 80", "http", "example.com:80", "example.com"},
		{"https default port 443", "https", "example.com:443", "example.com"},

		// Non-default ports preserved
		{"http non-default port", "http", "example.com:8080", "example.com:8080"},
		{"https non-default port", "https", "example.com:8443", "example.com:8443"},

		// Cross-scheme default ports preserved (443 is not default for http)
		{"http with port 443", "http", "example.com:443", "example.com:443"},
		{"https with port 80", "https", "example.com:80", "example.com:80"},

		// IP addresses
		{"ipv4 no port", "http", "127.0.0.1", "127.0.0.1"},
		{"ipv4 default port", "http", "127.0.0.1:80", "127.0.0.1"},
		{"ipv4 non-default port", "http", "127.0.0.1:8080", "127.0.0.1:8080"},
		{"ipv4 https default port", "https", "10.0.0.1:443", "10.0.0.1"},

		// IPv6 addresses
		{"ipv6 no port", "http", "[::1]", "[::1]"},
		{"ipv6 default port http", "http", "[::1]:80", "[::1]"},
		{"ipv6 default port https", "https", "[::1]:443", "[::1]"},
		{"ipv6 non-default port", "https", "[::1]:8443", "[::1]:8443"},
		{"ipv6 full address default port", "http", "[2001:db8::1]:80", "[2001:db8::1]"},
		{"ipv6 full address non-default", "http", "[2001:db8::1]:9090", "[2001:db8::1]:9090"},

		// IPv6 zone identifiers are case-sensitive (RFC 6874): the address is
		// normalized, the zone keeps its case
		{"ipv6 zone case preserved", "http", "[fe80::1%25ETH0]:80", "[fe80::1%25ETH0]"},
		{"ipv6 zone case preserved non-default port", "http", "[fe80::1%25ETH0]:8080", "[fe80::1%25ETH0]:8080"},

		// DNS names compare in IDNA ASCII form
		{"idna unicode host", "http", "bücher.de", "xn--bcher-kva.de"},
		{"idna uppercase unicode host default port", "http", "BÜCHER.de:80", "xn--bcher-kva.de"},

		// Empty host
		{"empty host", "http", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := &url.URL{Scheme: tt.scheme, Host: tt.host}
			got := normalizeHost(u)
			if got != tt.want {
				t.Errorf("normalizeHost(%s://%s) = %q, want %q", tt.scheme, tt.host, got, tt.want)
			}
		})
	}
}

func TestFollowSameHostRedirectWithPort(t *testing.T) {
	tests := []struct {
		name        string
		oldURL      string
		newURL      string
		shouldAllow bool
	}{
		// Basic same host
		{"same host no port", "http://example.com/a", "http://example.com/b", true},
		{"same host same path", "http://example.com/a", "http://example.com/a", true},

		// Default port normalization (the bug from #4685)
		{"old has :80 new does not", "http://example.com:80/a", "http://example.com/b", true},
		{"new has :80 old does not", "http://example.com/a", "http://example.com:80/b", true},
		{"both have :80", "http://example.com:80/a", "http://example.com:80/b", true},
		{"old has :443 new does not https", "https://example.com:443/a", "https://example.com/b", true},
		{"new has :443 old does not https", "https://example.com/a", "https://example.com:443/b", true},
		{"both have :443 https", "https://example.com:443/a", "https://example.com:443/b", true},

		// Relative redirect (host carried from original request)
		{"relative redirect same host", "http://example.com/a", "http://example.com/target", true},

		// IP address with default port
		{"ip old has :80 new does not", "http://127.0.0.1:80/a", "http://127.0.0.1/b", true},
		{"ip new has :80 old does not", "http://127.0.0.1/a", "http://127.0.0.1:80/b", true},
		{"ip both no port", "http://127.0.0.1/a", "http://127.0.0.1/b", true},

		// Different hosts should be blocked
		{"different host", "http://example.com/a", "http://other.com/b", false},
		{"different host with port", "http://example.com:80/a", "http://other.com:80/b", false},
		{"different ip", "http://127.0.0.1/a", "http://127.0.0.2/b", false},

		// Non-default ports
		{"same non-default port", "http://example.com:8080/a", "http://example.com:8080/b", true},
		{"different non-default port", "http://example.com:8080/a", "http://example.com:9090/b", false},
		{"non-default vs no port", "http://example.com:8080/a", "http://example.com/b", false},
		{"no port vs non-default", "http://example.com/a", "http://example.com:8080/b", false},

		// Cross-scheme port (443 on http is non-default, should not strip)
		{"http port 443 vs no port", "http://example.com:443/a", "http://example.com/b", false},
		{"https port 80 vs no port", "https://example.com:80/a", "https://example.com/b", false},

		// IPv6
		{"ipv6 same host", "http://[::1]/a", "http://[::1]/b", true},
		{"ipv6 default port normalization", "http://[::1]:80/a", "http://[::1]/b", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkFn := makeCheckRedirectFunc(FollowSameHostRedirect, 10)
			oldReq, _ := http.NewRequest("GET", tt.oldURL, nil)
			newReq, _ := http.NewRequest("GET", tt.newURL, nil)
			err := checkFn(newReq, []*http.Request{oldReq})
			allowed := err == nil
			if allowed != tt.shouldAllow {
				t.Errorf("redirect from %q to %q: allowed=%v, want %v", tt.oldURL, tt.newURL, allowed, tt.shouldAllow)
			}
		})
	}
}

func TestFollowSameHostRedirectViaHost(t *testing.T) {
	// When via[0].Host is set (e.g. Host header override), it takes precedence over URL.Host
	checkFn := makeCheckRedirectFunc(FollowSameHostRedirect, 10)

	oldReq, _ := http.NewRequest("GET", "http://proxy.internal/a", nil)
	oldReq.Host = "example.com"
	newReq, _ := http.NewRequest("GET", "http://example.com/b", nil)

	err := checkFn(newReq, []*http.Request{oldReq})
	if err != nil {
		t.Errorf("redirect should be allowed when via[0].Host matches new host, got err: %v", err)
	}

	// Mismatch: via[0].Host differs from redirect target
	oldReq2, _ := http.NewRequest("GET", "http://proxy.internal/a", nil)
	oldReq2.Host = "other.com"
	newReq2, _ := http.NewRequest("GET", "http://example.com/b", nil)

	err = checkFn(newReq2, []*http.Request{oldReq2})
	if err == nil {
		t.Errorf("redirect should be blocked when via[0].Host differs from new host")
	}
}

func TestDontFollowRedirect(t *testing.T) {
	checkFn := makeCheckRedirectFunc(DontFollowRedirect, 10)
	oldReq, _ := http.NewRequest("GET", "http://example.com/a", nil)
	newReq, _ := http.NewRequest("GET", "http://example.com/b", nil)

	err := checkFn(newReq, []*http.Request{oldReq})
	if err != http.ErrUseLastResponse {
		t.Errorf("DontFollowRedirect should always return ErrUseLastResponse, got: %v", err)
	}
}

func TestFollowAllRedirect(t *testing.T) {
	checkFn := makeCheckRedirectFunc(FollowAllRedirect, 10)

	// Same host
	oldReq, _ := http.NewRequest("GET", "http://example.com/a", nil)
	newReq, _ := http.NewRequest("GET", "http://example.com/b", nil)
	if err := checkFn(newReq, []*http.Request{oldReq}); err != nil {
		t.Errorf("FollowAllRedirect should allow same host redirect, got: %v", err)
	}

	// Different host
	oldReq2, _ := http.NewRequest("GET", "http://example.com/a", nil)
	newReq2, _ := http.NewRequest("GET", "http://other.com/b", nil)
	if err := checkFn(newReq2, []*http.Request{oldReq2}); err != nil {
		t.Errorf("FollowAllRedirect should allow cross-host redirect, got: %v", err)
	}
}

func TestRedirectCallback(t *testing.T) {
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/final", http.StatusFound)
	}))
	defer source.Close()

	var gotHost string
	ctx := WithRedirectCallback(context.Background(), func(_ context.Context, host string) error {
		gotHost = host
		return nil
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if want := destination.URL + "/final"; gotHost != want {
		t.Fatalf("redirect callback url = %q, want %q", gotHost, want)
	}
}

func TestRedirectCallbackPreservesSchemeAndPort(t *testing.T) {
	oldReq, err := http.NewRequest(http.MethodGet, "http://source.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	var gotHost string
	ctx := WithRedirectCallback(context.Background(), func(_ context.Context, host string) error {
		gotHost = host
		return nil
	})
	newReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://EXAMPLE.COM:8080/final", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := makeCheckRedirectFunc(FollowAllRedirect, 10)(newReq, []*http.Request{oldReq}); err != nil {
		t.Fatal(err)
	}
	if gotHost != "http://EXAMPLE.COM:8080/final" {
		t.Fatalf("redirect callback url = %q, want %q", gotHost, "http://EXAMPLE.COM:8080/final")
	}
}

func TestRedirectCallbackObservesRequestCancellation(t *testing.T) {
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer source.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ctx = WithRedirectCallback(ctx, func(ctx context.Context, _ string) error {
		<-ctx.Done()
		return ctx.Err()
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = (&http.Client{CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}).Do(req)
	if err == nil {
		t.Fatal("expected canceled redirect")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("redirect cancellation took %s", elapsed)
	}
}

func TestFollowSameSchemeRedirect(t *testing.T) {
	tests := []struct {
		name        string
		oldURL      string
		newURL      string
		shouldAllow bool
	}{
		// same scheme should be allowed
		{"http to http", "http://example.com/a", "http://example.com/b", true},
		{"https to https", "https://example.com/a", "https://example.com/b", true},
		{"http to http different host", "http://example.com/a", "http://other.com/b", true},
		{"https to https different host", "https://example.com/a", "https://other.com/b", true},

		// cross-scheme should be blocked
		{"http to https", "http://example.com/a", "https://example.com/b", false},
		{"https to http", "https://example.com/a", "http://example.com/b", false},
		{"http to https different host", "http://example.com/a", "https://other.com/b", false},
		{"https to http different host", "https://example.com/a", "http://other.com/b", false},

		// same scheme with ports
		{"http with port to http", "http://example.com:8080/a", "http://example.com:9090/b", true},
		{"https with port to https", "https://example.com:8443/a", "https://example.com:443/b", true},
		{"http with port to https", "http://example.com:80/a", "https://example.com:443/b", false},

		// ipv4
		{"ipv4 http to http", "http://127.0.0.1/a", "http://127.0.0.1/b", true},
		{"ipv4 http to https", "http://127.0.0.1/a", "https://127.0.0.1/b", false},

		// ipv6
		{"ipv6 https to https", "https://[::1]/a", "https://[::1]/b", true},
		{"ipv6 https to http", "https://[::1]/a", "http://[::1]/b", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkFn := makeCheckRedirectFunc(FollowSameSchemeRedirect, 10)
			oldReq, _ := http.NewRequest("GET", tt.oldURL, nil)
			newReq, _ := http.NewRequest("GET", tt.newURL, nil)
			err := checkFn(newReq, []*http.Request{oldReq})
			allowed := err == nil
			if allowed != tt.shouldAllow {
				t.Errorf("redirect from %q to %q: allowed=%v, want %v", tt.oldURL, tt.newURL, allowed, tt.shouldAllow)
			}
		})
	}
}

func TestFollowSameSchemeRedirectChain(t *testing.T) {
	checkFn := makeCheckRedirectFunc(FollowSameSchemeRedirect, 10)

	// multi-hop chain within same scheme should work
	req1, _ := http.NewRequest("GET", "http://example.com/a", nil)
	req2, _ := http.NewRequest("GET", "http://example.com/b", nil)
	req3, _ := http.NewRequest("GET", "http://example.com/c", nil)
	err := checkFn(req3, []*http.Request{req1, req2})
	if err != nil {
		t.Errorf("same-scheme redirect chain should be allowed, got: %v", err)
	}

	// chain where last hop changes scheme should be blocked
	req4, _ := http.NewRequest("GET", "https://example.com/d", nil)
	err = checkFn(req4, []*http.Request{req1, req2})
	if err == nil {
		t.Errorf("cross-scheme redirect at end of chain should be blocked")
	}
}

func TestFollowSameSchemeRedirectMaxRedirects(t *testing.T) {
	checkFn := makeCheckRedirectFunc(FollowSameSchemeRedirect, 2)

	req, _ := http.NewRequest("GET", "http://example.com/c", nil)
	via := make([]*http.Request, 3)
	for i := range via {
		via[i], _ = http.NewRequest("GET", "http://example.com/"+string(rune('a'+i)), nil)
	}
	if err := checkFn(req, via); err == nil {
		t.Errorf("should block after exceeding maxRedirects=2 with 3 via requests")
	}
}

func TestMaxRedirects(t *testing.T) {
	// Exceeding explicit max
	checkFn := makeCheckRedirectFunc(FollowAllRedirect, 2)
	req, _ := http.NewRequest("GET", "http://example.com/c", nil)
	via := make([]*http.Request, 3)
	for i := range via {
		via[i], _ = http.NewRequest("GET", "http://example.com/"+string(rune('a'+i)), nil)
	}
	if err := checkFn(req, via); err == nil {
		t.Errorf("should block after exceeding maxRedirects=2 with 3 via requests")
	}

	// Within explicit max
	checkFn2 := makeCheckRedirectFunc(FollowAllRedirect, 5)
	via2 := make([]*http.Request, 3)
	for i := range via2 {
		via2[i], _ = http.NewRequest("GET", "http://example.com/"+string(rune('a'+i)), nil)
	}
	if err := checkFn2(req, via2); err != nil {
		t.Errorf("should allow within maxRedirects=5 with 3 via requests, got: %v", err)
	}

	// maxRedirects=0 uses default (10)
	checkFn3 := makeCheckRedirectFunc(FollowAllRedirect, 0)
	via3 := make([]*http.Request, 11)
	for i := range via3 {
		via3[i], _ = http.NewRequest("GET", "http://example.com/x", nil)
	}
	if err := checkFn3(req, via3); err == nil {
		t.Errorf("should block after exceeding default maxRedirects (10) with 11 via requests")
	}

	via4 := make([]*http.Request, 9)
	for i := range via4 {
		via4[i], _ = http.NewRequest("GET", "http://example.com/x", nil)
	}
	if err := checkFn3(req, via4); err != nil {
		t.Errorf("should allow within default maxRedirects (10) with 9 via requests, got: %v", err)
	}
}

func TestFollowSameHostSameSchemeRedirect(t *testing.T) {
	tests := []struct {
		name        string
		oldURL      string
		newURL      string
		shouldAllow bool
	}{
		{"same host and scheme", "http://example.com/a", "http://example.com/b", true},
		{"other host, same scheme", "http://example.com/a", "http://other.com/b", false},
		{"same host, other scheme", "http://example.com/a", "https://example.com/b", false},
		{"other host and scheme", "http://example.com/a", "https://other.com/b", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkFn := makeCheckRedirectFunc(FollowSameHostSameSchemeRedirect, 10)
			oldReq, _ := http.NewRequest("GET", tt.oldURL, nil)
			newReq, _ := http.NewRequest("GET", tt.newURL, nil)
			allowed := checkFn(newReq, []*http.Request{oldReq}) == nil
			if allowed != tt.shouldAllow {
				t.Errorf("redirect from %q to %q: allowed=%v, want %v", tt.oldURL, tt.newURL, allowed, tt.shouldAllow)
			}
		})
	}
}
