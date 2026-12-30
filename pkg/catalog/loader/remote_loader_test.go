package loader

import (
	"bytes"
	"errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/boundedread"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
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
	if wrappedStore.config.ExecutorOptions != store.config.ExecutorOptions {
		t.Fatalf("expected New to preserve caller ExecutorOptions pointer")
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

func TestRemoteTemplateMetadataTagsAndSingleFetch(t *testing.T) {
	const validTemplate = `id: remote-meta-template
info:
  name: Remote Meta Template
  author: tester
  severity: info
  tags: remotetag
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var allowedHits atomic.Int32
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer allowedSrv.Close()

	var unlistedHits atomic.Int32
	unlistedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unlistedHits.Add(1)
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer unlistedSrv.Close()

	baseStore, _ := newWorkflowValidateStore(t, "remote-meta-base", nil)
	options := baseStore.config.ExecutorOptions.Options.Copy()
	options.RemoteTemplateDomainList = []string{serverHost(t, allowedSrv.URL)}
	tplURL := allowedSrv.URL + "/meta.yaml"
	options.Templates = []string{tplURL}
	cfg := NewConfig(options, baseStore.config.ExecutorOptions.Catalog, baseStore.config.ExecutorOptions)
	cfg.StoreId = "remote-meta-store"
	store, err := New(cfg)
	if err != nil {
		t.Fatalf("unexpected New error: %v", err)
	}

	// Direct ReaderFromPathOrURL must reject unlisted initial URL before fetching.
	if _, err := utils.ReaderFromPathOrURL(unlistedSrv.URL+"/workflow.yaml", store.config.Catalog); err == nil {
		t.Fatalf("expected unlisted initial URL to be rejected")
	}
	if got := unlistedHits.Load(); got != 0 {
		t.Fatalf("expected 0 requests to unlisted server, got %d", got)
	}

	// First accepted snapshot wins under SetRemoteTemplateSnapshot.
	snapStore, ok := store.config.Catalog.(utils.RemoteTemplateSnapshotStore)
	if !ok {
		t.Fatalf("expected store catalog to implement RemoteTemplateSnapshotStore")
	}
	key := "https://example.invalid/snap.yaml"
	first := snapStore.SetRemoteTemplateSnapshot(key, []byte("first"))
	second := snapStore.SetRemoteTemplateSnapshot(key, []byte("second"))
	if string(first) != "first" || string(second) != "first" {
		t.Fatalf("expected first snapshot to win, got %q and %q", string(first), string(second))
	}

	// Remote template must remain visible to metadata/tag listing and fetch once on Load.
	if err := store.LoadTemplatesOnlyMetadata(); err != nil {
		t.Fatalf("unexpected LoadTemplatesOnlyMetadata error: %v", err)
	}
	if len(store.Templates()) != 1 || store.Templates()[0].ID != "remote-meta-template" {
		t.Fatalf("expected 1 remote template in metadata load, got %d", len(store.Templates()))
	}
	tags, err := store.LoadTemplateTags()
	if err != nil {
		t.Fatalf("unexpected LoadTemplateTags error: %v", err)
	}
	if tags["remotetag"] != 1 {
		t.Fatalf("expected remotetag count 1, got %v", tags)
	}
	if got := allowedHits.Load(); got != 1 {
		t.Fatalf("expected allowed template URL to be fetched once across metadata+tag listing, got %d", got)
	}

	// Fresh store for full Load must fetch the remote URL once across filtering + compilation.
	var loadHits atomic.Int32
	loadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loadHits.Add(1)
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer loadSrv.Close()

	loadOpts := baseStore.config.ExecutorOptions.Options.Copy()
	loadOpts.RemoteTemplateDomainList = []string{serverHost(t, loadSrv.URL)}
	loadOpts.Templates = []string{loadSrv.URL + "/single.yaml"}
	loadCfg := NewConfig(loadOpts, baseStore.config.ExecutorOptions.Catalog, baseStore.config.ExecutorOptions)
	loadCfg.StoreId = "remote-single-fetch"
	loadStore, err := New(loadCfg)
	if err != nil {
		t.Fatalf("unexpected loadStore New error: %v", err)
	}
	if err := loadStore.Load(); err != nil {
		t.Fatalf("unexpected loadStore Load error: %v", err)
	}
	if len(loadStore.Templates()) != 1 {
		t.Fatalf("expected 1 loaded template, got %d", len(loadStore.Templates()))
	}
	if got := loadHits.Load(); got != 1 {
		t.Fatalf("expected remote -t URL to be fetched once, got %d", got)
	}

	// A pre-existing shared Parser.Cache() entry must not shadow the active
	// store's accepted remote snapshot during metadata or tag listing.
	var cachedHits atomic.Int32
	shadowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cachedHits.Add(1) == 1 {
			_, _ = w.Write([]byte(`id: stale-cached-template
info:
  name: Stale Cached
  author: tester
  severity: info
  tags: staletag
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`))
			return
		}
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer shadowSrv.Close()

	shadowURL := shadowSrv.URL + "/shadow.yaml"
	// Prime the shared parser cache via an unwrapped catalog.
	if _, err := baseStore.config.ExecutorOptions.Parser.ParseTemplate(shadowURL, baseStore.config.ExecutorOptions.Catalog); err != nil {
		t.Fatalf("unexpected cache prime error: %v", err)
	}
	shadowOpts := baseStore.config.ExecutorOptions.Options.Copy()
	shadowOpts.RemoteTemplateDomainList = []string{serverHost(t, shadowSrv.URL)}
	shadowOpts.Templates = []string{shadowURL}
	shadowCfg := NewConfig(shadowOpts, baseStore.config.ExecutorOptions.Catalog, baseStore.config.ExecutorOptions)
	shadowCfg.StoreId = "remote-shadow-check"
	shadowStore, err := New(shadowCfg)
	if err != nil {
		t.Fatalf("unexpected shadowStore New error: %v", err)
	}
	if err := shadowStore.LoadTemplatesOnlyMetadata(); err != nil {
		t.Fatalf("unexpected shadowStore LoadTemplatesOnlyMetadata error: %v", err)
	}
	if len(shadowStore.Templates()) != 1 || shadowStore.Templates()[0].ID != "remote-meta-template" {
		t.Fatalf("expected accepted snapshot ID remote-meta-template, got %+v", shadowStore.Templates())
	}
	shadowTags, err := shadowStore.LoadTemplateTags()
	if err != nil {
		t.Fatalf("unexpected shadowStore LoadTemplateTags error: %v", err)
	}
	if shadowTags["remotetag"] != 1 || shadowTags["staletag"] != 0 {
		t.Fatalf("expected only remotetag from accepted snapshot, got %v", shadowTags)
	}
}

func TestReadTemplateFromURIDisplayValidatesRedirects(t *testing.T) {
	const validTemplate = `id: display-redirect
info:
  name: Display Redirect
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

	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer allowedSrv.Close()

	entrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/allowed.yaml":
			http.Redirect(w, r, allowedSrv.URL+"/template.yaml", http.StatusFound)
		case "/blocked.yaml":
			http.Redirect(w, r, unlistedSrv.URL+"/template.yaml", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer entrySrv.Close()

	baseStore, _ := newWorkflowValidateStore(t, "display-redirect-base", nil)
	options := baseStore.config.ExecutorOptions.Options.Copy()
	options.RemoteTemplateDomainList = []string{serverHost(t, entrySrv.URL), serverHost(t, allowedSrv.URL)}
	cfg := NewConfig(options, baseStore.config.ExecutorOptions.Catalog, baseStore.config.ExecutorOptions)
	cfg.StoreId = "display-redirect-store"
	store, err := New(cfg)
	if err != nil {
		t.Fatalf("unexpected New error: %v", err)
	}

	body, err := store.ReadTemplateFromURI(entrySrv.URL+"/allowed.yaml", true)
	if err != nil {
		t.Fatalf("expected allowlisted redirect to load, got %v", err)
	}
	if string(body) != validTemplate {
		t.Fatalf("expected redirected template body, got %q", string(body))
	}

	start := time.Now()
	if _, err := store.ReadTemplateFromURI(entrySrv.URL+"/blocked.yaml", true); err == nil {
		t.Fatalf("expected display redirect to an unlisted host to be rejected")
	} else if !strings.Contains(err.Error(), "remote-template-domain") {
		t.Fatalf("expected the allowlist error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("rejected display redirect was retried for %s", elapsed)
	}
}

func TestSharedParserReusesRemoteTemplateSnapshotAcrossStores(t *testing.T) {
	const validTemplate = `id: shared-remote-snapshot
info:
  name: Shared Remote Snapshot
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer srv.Close()

	baseStore, _ := newWorkflowValidateStore(t, "shared-remote-snapshot-base", nil)
	tplURL := srv.URL + "/shared.yaml"
	newStore := func(id string) *Store {
		options := baseStore.config.ExecutorOptions.Options.Copy()
		options.RemoteTemplateDomainList = []string{serverHost(t, srv.URL)}
		options.Templates = []string{tplURL}
		cfg := NewConfig(options, baseStore.config.ExecutorOptions.Catalog, baseStore.config.ExecutorOptions)
		cfg.StoreId = id
		store, err := New(cfg)
		if err != nil {
			t.Fatalf("unexpected New error for %s: %v", id, err)
		}
		return store
	}

	first := newStore("shared-remote-store-1")
	second := newStore("shared-remote-store-2")
	if err := first.LoadTemplatesOnlyMetadata(); err != nil {
		t.Fatalf("unexpected first LoadTemplatesOnlyMetadata error: %v", err)
	}
	if err := second.LoadTemplatesOnlyMetadata(); err != nil {
		t.Fatalf("unexpected second LoadTemplatesOnlyMetadata error: %v", err)
	}
	if len(first.Templates()) != 1 || len(second.Templates()) != 1 {
		t.Fatalf("expected both stores to load the remote template, got %d and %d", len(first.Templates()), len(second.Templates()))
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected shared parser stores to fetch the URL once, got %d", got)
	}
}

func TestReadTemplateFromURIDisplayRetriesTransientError(t *testing.T) {
	const validTemplate = `id: display-retry
info:
  name: Display Retry
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer srv.Close()

	baseStore, _ := newWorkflowValidateStore(t, "display-retry-base", nil)
	options := baseStore.config.ExecutorOptions.Options.Copy()
	options.RemoteTemplateDomainList = []string{serverHost(t, srv.URL)}
	cfg := NewConfig(options, baseStore.config.ExecutorOptions.Catalog, baseStore.config.ExecutorOptions)
	cfg.StoreId = "display-retry-store"
	store, err := New(cfg)
	if err != nil {
		t.Fatalf("unexpected New error: %v", err)
	}

	body, err := store.ReadTemplateFromURI(srv.URL+"/retry.yaml", true)
	if err != nil {
		t.Fatalf("expected retryable display fetch to succeed, got %v", err)
	}
	if string(body) != validTemplate {
		t.Fatalf("expected template body, got %q", string(body))
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("expected display fetch to retry once, got %d attempts", got)
	}
}

func TestDisabledTemplateCacheFetchesFreshRemoteTemplateAcrossStores(t *testing.T) {
	const firstTemplate = `id: disabled-cache-one
info:
  name: Disabled Cache One
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	const secondTemplate = `id: disabled-cache-two
info:
  name: Disabled Cache Two
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			_, _ = w.Write([]byte(firstTemplate))
			return
		}
		_, _ = w.Write([]byte(secondTemplate))
	}))
	defer srv.Close()

	baseStore, _ := newWorkflowValidateStore(t, "disabled-cache-base", nil)
	sharedParser := baseStore.config.ExecutorOptions.Parser
	tplURL := srv.URL + "/fresh.yaml"
	newStore := func(id string) *Store {
		options := baseStore.config.ExecutorOptions.Options.Copy()
		options.RemoteTemplateDomainList = []string{serverHost(t, srv.URL)}
		options.Templates = []string{tplURL}
		options.DoNotCacheTemplates = true
		execOpts := baseStore.config.ExecutorOptions.Copy()
		execOpts.Options = options
		execOpts.Parser = sharedParser
		execOpts.DoNotCache = true
		cfg := NewConfig(options, baseStore.config.ExecutorOptions.Catalog, execOpts)
		cfg.StoreId = id
		store, err := New(cfg)
		if err != nil {
			t.Fatalf("unexpected New error for %s: %v", id, err)
		}
		return store
	}

	first := newStore("disabled-cache-store-1")
	if err := first.LoadTemplatesOnlyMetadata(); err != nil {
		t.Fatalf("unexpected first LoadTemplatesOnlyMetadata error: %v", err)
	}
	if len(first.Templates()) != 1 || first.Templates()[0].ID != "disabled-cache-one" {
		t.Fatalf("expected first template disabled-cache-one, got %+v", first.Templates())
	}

	second := newStore("disabled-cache-store-2")
	if err := second.LoadTemplatesOnlyMetadata(); err != nil {
		t.Fatalf("unexpected second LoadTemplatesOnlyMetadata error: %v", err)
	}
	if len(second.Templates()) != 1 || second.Templates()[0].ID != "disabled-cache-two" {
		t.Fatalf("expected second template disabled-cache-two, got %+v", second.Templates())
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected disabled template cache to fetch remote bytes again, got %d request(s)", got)
	}
}

func TestReadTemplateFromURIRejectsNonSuccessStatusAndOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing.yaml":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		case "/huge.yaml":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), int(boundedread.MaxSpecFileSize)+1))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("id: ok\n"))
		}
	}))
	defer srv.Close()

	baseStore, _ := newWorkflowValidateStore(t, "display-status-base", nil)
	options := baseStore.config.ExecutorOptions.Options.Copy()
	options.RemoteTemplateDomainList = []string{serverHost(t, srv.URL)}
	cfg := NewConfig(options, baseStore.config.ExecutorOptions.Catalog, baseStore.config.ExecutorOptions)
	cfg.StoreId = "display-status-store"
	store, err := New(cfg)
	if err != nil {
		t.Fatalf("unexpected New error: %v", err)
	}

	if _, err := store.ReadTemplateFromURI(srv.URL+"/missing.yaml", true); err == nil {
		t.Fatalf("expected HTTP 404 response to return an error")
	}
	if _, err := store.ReadTemplateFromURI(srv.URL+"/huge.yaml", true); err == nil || !errors.Is(err, boundedread.ErrTooLarge) {
		t.Fatalf("expected oversized response to fail with boundedread.ErrTooLarge, got %v", err)
	}
}
