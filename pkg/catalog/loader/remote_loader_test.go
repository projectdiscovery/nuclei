package loader

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func serverHost(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Host
}

// A remote list that cannot be read to the end must name the URL it came
// from: the caller sees only the message, never the request.
func TestRemoteContentReadErrorNamesTheURL(t *testing.T) {
	body := strings.Repeat("a", 128*1024) // one line, past bufio.Scanner's token limit
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	result := getRemoteContent(server.URL+"/list.txt", []string{serverHost(t, server.URL)}, Template)
	if result.Error == nil {
		t.Fatal("expected a read error for a list with an oversized line")
	}
	if !strings.Contains(result.Error.Error(), server.URL) {
		t.Fatalf("error does not name the URL it came from: %q", result.Error.Error())
	}
}

// Host names are case-insensitive and an explicit port does not make a
// different host, so an allowlisted domain must accept both forms.
func TestValidateRemoteTemplateURLHostMatching(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		allowed []string
	}{
		{"case differs", "https://Example.COM/templates/a.yaml", []string{"example.com"}},
		{"explicit https port", "https://example.com:443/templates/a.yaml", []string{"example.com"}},
		{"explicit http port", "http://example.com:80/templates/a.yaml", []string{"example.com"}},
		{"port in the allowlist", "https://example.com:8443/templates/a.yaml", []string{"example.com:8443"}},
		{"surrounding spaces in the allowlist", "https://example.com/a.yaml", []string{" example.com "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateRemoteTemplateURL(tc.target, tc.allowed); err != nil {
				t.Fatalf("allowlisted host rejected: %v", err)
			}
		})
	}
}

// An entry without a port admits only the scheme's default port, so another
// service on the same host needs its own entry.
func TestValidateRemoteTemplateURLRejectsOtherPorts(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		allowed []string
	}{
		{"non-default port", "https://example.com:8443/templates/a.yaml", []string{"example.com"}},
		{"non-default port over http", "http://example.com:8080/templates/a.yaml", []string{"example.com"}},
		{"port differs from the listed one", "https://example.com:9443/templates/a.yaml", []string{"example.com:8443"}},
		{"default port against a listed port", "https://example.com/templates/a.yaml", []string{"example.com:8443"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateRemoteTemplateURL(tc.target, tc.allowed); err == nil {
				t.Fatalf("%s accepted for allowlist %v", tc.target, tc.allowed)
			}
		})
	}
}

// A URL that points at a template is loaded as that template whatever its
// query string or extension case, instead of being fetched and read as a
// list of URLs.
func TestRemoteContentLoadsTemplateURLAsTemplate(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("id: fetched-as-a-list\n"))
	}))
	defer server.Close()
	allowed := []string{serverHost(t, server.URL)}

	for _, suffix := range []string{"/t.yaml", "/t.yaml?raw=1", "/t.YAML", "/t.json", "/t.JSON?v=2"} {
		t.Run(suffix, func(t *testing.T) {
			requests.Store(0)
			result := getRemoteContent(server.URL+suffix, allowed, Template)
			if result.Error != nil {
				t.Fatalf("unexpected error: %v", result.Error)
			}
			if len(result.Content) != 1 || result.Content[0] != server.URL+suffix {
				t.Fatalf("expected the URL to be loaded as a template, got %v", result.Content)
			}
			if n := requests.Load(); n != 0 {
				t.Fatalf("the template URL was fetched and read as a list (%d request(s))", n)
			}
		})
	}
}

func TestLoaderNewWrapsCatalogWithRemoteRedirectValidator(t *testing.T) {
	const validTemplate = `id: loader-redirect-template
info:
  name: Loader Redirect Template
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	unlistedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer unlistedSrv.Close()

	entrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, unlistedSrv.URL+"/target.yaml", http.StatusFound)
	}))
	defer entrySrv.Close()

	store, _ := newWorkflowValidateStore(t, "loader-remote-redirect-check", nil)
	store.config.RemoteTemplateDomainList = []string{serverHost(t, entrySrv.URL)}
	store.config.Catalog = nil

	options := store.config.ExecutorOptions.Options.Copy()
	options.RemoteTemplateDomainList = []string{serverHost(t, entrySrv.URL)}
	options.Templates = []string{entrySrv.URL + "/entry.yaml"}
	cfg := NewConfig(options, store.config.ExecutorOptions.Catalog, store.config.ExecutorOptions)
	cfg.StoreId = "loader-remote-redirect-check-2"
	wrappedStore, err := New(cfg)
	if err != nil {
		t.Fatalf("unexpected New error: %v", err)
	}

	if err := wrappedStore.Load(); err != nil {
		t.Fatalf("unexpected Load error: %v", err)
	}
	if len(wrappedStore.Templates()) != 0 {
		t.Fatalf("expected redirect to unlisted host to be rejected, got %d template(s)", len(wrappedStore.Templates()))
	}

	// Reusing a broader-allowlist store's wrapped catalog/options in a narrower
	// store must rebind to the narrower allowlist and reject the redirect.
	broadOpts := store.config.ExecutorOptions.Options.Copy()
	broadOpts.RemoteTemplateDomainList = []string{serverHost(t, entrySrv.URL), serverHost(t, unlistedSrv.URL)}
	broadOpts.Templates = []string{entrySrv.URL + "/entry.yaml"}
	broadCfg := NewConfig(broadOpts, store.config.ExecutorOptions.Catalog, store.config.ExecutorOptions)
	broadCfg.StoreId = "loader-remote-redirect-broad"
	broadStore, err := New(broadCfg)
	if err != nil {
		t.Fatalf("unexpected broad New error: %v", err)
	}

	narrowOpts := store.config.ExecutorOptions.Options.Copy()
	narrowOpts.RemoteTemplateDomainList = []string{serverHost(t, entrySrv.URL)}
	narrowOpts.Templates = []string{entrySrv.URL + "/entry.yaml"}
	narrowCfg := NewConfig(narrowOpts, broadStore.config.Catalog, broadStore.config.ExecutorOptions)
	narrowCfg.StoreId = "loader-remote-redirect-narrow"
	narrowStore, err := New(narrowCfg)
	if err != nil {
		t.Fatalf("unexpected narrow New error: %v", err)
	}
	if err := narrowStore.Load(); err != nil {
		t.Fatalf("unexpected narrow Load error: %v", err)
	}
	if len(narrowStore.Templates()) != 0 {
		t.Fatalf("expected rebound narrower allowlist to reject redirect, got %d template(s)", len(narrowStore.Templates()))
	}
}
