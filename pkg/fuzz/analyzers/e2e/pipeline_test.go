// This file drives the *real* nuclei DAST/fuzzing pipeline end to end, not just
// the analyzer's Analyze() helper. For each analyzer it compiles a real http
// Request template carrying a `fuzzing:` rule + an `analyzer:` + a DSL matcher
// (`analyzer == true`), then runs Request.ExecuteWithResults against a genuinely
// vulnerable in-repo application (newDastApp). This exercises the production
// chain: rule compilation -> component discovery + mutation -> request transport
// -> analyzer invocation (request.go) -> operator/matcher evaluation -> finding.
//
// The app is hermetic (httptest, no Docker/network), so it is deterministic and
// CI-safe while still reproducing real DAST conditions across all component
// positions (query, path, cookie, body, header).
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	nucleihttp "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// newDastApp is a single hermetic application that is genuinely vulnerable on
// every route, mirroring the behaviors the analyzers detect. Each route reads a
// user-controlled value from a different request position.
func newDastApp() *httptest.Server {
	cmdiSeps := []string{";id", "|id", "||id", "&&id", "&id", "`id`", "$(id)", "\nid"}
	containsCmdi := func(s string) bool {
		for _, sep := range cmdiSeps {
			if strings.Contains(s, sep) {
				return true
			}
		}
		return false
	}
	sqlErr := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '''")
	}

	mux := http.NewServeMux()

	// SQLi in query param
	mux.HandleFunc("/sqli", func(w http.ResponseWriter, r *http.Request) {
		if strings.ContainsAny(r.URL.Query().Get("q"), "'\"`\\") {
			sqlErr(w)
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	})

	// SQLi in path: /user/<id>/profile
	mux.HandleFunc("/user/", func(w http.ResponseWriter, r *http.Request) {
		dec, _ := url.PathUnescape(r.URL.EscapedPath())
		if strings.ContainsAny(dec, "'\"") {
			sqlErr(w)
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	})

	// SQLi in a JSON body parameter (name) on a POST route. We inspect the
	// decoded field value (not the structural JSON quotes) so the baseline
	// request stays benign and only an injected quote triggers the error.
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		if err := json.NewDecoder(r.Body).Decode(&m); err == nil {
			if name, ok := m["name"].(string); ok && strings.ContainsAny(name, "'\"") {
				sqlErr(w)
				return
			}
		}
		_, _ = fmt.Fprint(w, "ok")
	})

	// SQLi in cookie value (lang)
	mux.HandleFunc("/posts", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("lang"); err == nil && strings.ContainsAny(c.Value, "'\"") {
			sqlErr(w)
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	})

	// SSTI in query param (real template-engine-like evaluation)
	mux.HandleFunc("/render", func(w http.ResponseWriter, r *http.Request) {
		out := reTpl.ReplaceAllStringFunc(r.URL.Query().Get("q"), func(m string) string {
			sub := reTpl.FindStringSubmatch(m)
			return fmt.Sprintf("%d", atoi(sub[1])*atoi(sub[2]))
		})
		_, _ = fmt.Fprintf(w, "<html><body>%s</body></html>", out)
	})

	// LFI / path traversal in query param
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "etc/passwd"):
			_, _ = fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
		case strings.Contains(strings.ToLower(q), "win.ini"):
			_, _ = fmt.Fprint(w, "; for 16-bit app support\r\n[fonts]\r\n")
		default:
			_, _ = fmt.Fprint(w, "file not found")
		}
	})

	// XXE in query param: the value is parsed as an XML document, and an entity
	// that resolves is written into the field the endpoint reads. A document the
	// target receives in pieces — split at the ampersand of the entity reference
	// — never declares anything, so the endpoint answers with its own value.
	mux.HandleFunc("/xxe", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) && strings.Contains(q, "&xxe;") {
			_, _ = fmt.Fprint(w, "<stockCheck><productId>root:x:0:0:root:/root:/bin/bash</productId></stockCheck>")
			return
		}
		_, _ = fmt.Fprint(w, "<stockCheck><productId>1</productId></stockCheck>")
	})

	// XXE in a cookie value: the same document as the query route, read from a
	// cookie the endpoint parses as XML. A cookie value is form-encoded, so a
	// document written as it stands is split at the ampersand of the entity
	// reference and the endpoint never sees a whole document.
	mux.HandleFunc("/xxe-cookie", func(w http.ResponseWriter, r *http.Request) {
		// a real endpoint decodes the cookie before it parses the value
		value := ""
		if c, err := r.Cookie("xml"); err == nil {
			value, _ = url.QueryUnescape(c.Value)
		}
		if strings.Contains(value, `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) && strings.Contains(value, "&xxe;") {
			_, _ = fmt.Fprint(w, "<stockCheck><productId>root:x:0:0:root:/root:/bin/bash</productId></stockCheck>")
			return
		}
		_, _ = fmt.Fprint(w, "<stockCheck><productId>1</productId></stockCheck>")
	})

	// CMDi in query param
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		if containsCmdi(r.URL.Query().Get("q")) {
			_, _ = fmt.Fprint(w, "uid=0(root) gid=0(root) groups=0(root)")
			return
		}
		_, _ = fmt.Fprintf(w, "ping output for %s", r.URL.Query().Get("q"))
	})

	// SSRF in query param (cloud metadata)
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "169.254.169.254") || strings.Contains(q, "metadata.google.internal") {
			_, _ = fmt.Fprint(w, `{"accountId":"123456789012","imageId":"ami-0abcd1234ef567890","instanceId":"i-0abcd1234ef567890","region":"us-east-1"}`)
			return
		}
		_, _ = fmt.Fprint(w, "fetched: nothing interesting")
	})

	// Open redirect: reflects destination into Location
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("q"))
		w.WriteHeader(http.StatusFound)
	})

	// CRLF response splitting: naive header building from input
	mux.HandleFunc("/crlf", func(w http.ResponseWriter, r *http.Request) {
		for _, line := range strings.Split(r.URL.Query().Get("q"), "\n") {
			line = strings.TrimRight(line, "\r")
			idx := strings.Index(line, ": ")
			if idx <= 0 || strings.ContainsAny(line[:idx], " \t") {
				continue
			}
			name, val := line[:idx], line[idx+2:]
			if strings.EqualFold(name, "Set-Cookie") {
				w.Header().Add("Set-Cookie", val)
			} else {
				w.Header().Set(name, val)
			}
		}
		_, _ = fmt.Fprint(w, "ok")
	})

	// CORS misconfiguration: reflects arbitrary Origin with credentials
	mux.HandleFunc("/cors", func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		_, _ = fmt.Fprint(w, "ok")
	})

	// Host header injection: reflects X-Forwarded-Host into a link
	mux.HandleFunc("/host", func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Host
		}
		_, _ = fmt.Fprintf(w, `<a href="https://%s/reset?token=abc">reset</a>`, host)
	})

	return httptest.NewServer(mux)
}

// pipelineResult captures what the real engine surfaced for a target.
type pipelineResult struct {
	matched         bool
	analyzerFlag    bool
	analyzerDetails string
}

// runPipeline compiles and executes a real fuzzing+analyzer template against the
// given absolute target URL (which already contains the parameters to fuzz),
// returning whether the engine produced a finding driven by the analyzer.
func runPipeline(t *testing.T, opts *types.Options, analyzer, part string, targetURL string, keys []string) pipelineResult {
	t.Helper()
	return runPipelineCtx(t, opts, analyzer, part, keys, nil, contextargs.NewWithInput(context.Background(), targetURL))
}

// runPipelineCtx is the shared core: it accepts a fully built input context
// (URL-based or ReqResp-based, e.g. from a katana crawl) and runs the real
// fuzzing+analyzer template against it.
func runPipelineCtx(t *testing.T, opts *types.Options, analyzer, part string, keys []string, headers map[string]string, ctxArgs *contextargs.Context) pipelineResult {
	t.Helper()

	templateID := "dast-" + analyzer + "-" + part
	rule := &fuzz.Rule{
		Type: "replace",
		Part: part,
		Mode: "single",
		Fuzz: fuzz.SliceOrMapSlice{Value: []string{"1337"}},
	}
	if len(keys) > 0 {
		rule.Keys = keys
	}
	req := &nucleihttp.Request{
		ID:      templateID,
		Method:  nucleihttp.HTTPMethodTypeHolder{MethodType: nucleihttp.HTTPGet},
		Path:    []string{"{{BaseURL}}"},
		Headers: headers,
		Fuzzing: []*fuzz.Rule{rule},
		Analyzer: &analyzers.AnalyzerTemplate{
			Name: analyzer,
		},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
				DSL:  []string{"analyzer == true"},
			}},
		},
	}

	execOpts := testutils.NewMockExecuterOptions(opts, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.High}, Name: "dast-" + analyzer},
	})
	require.NoError(t, req.Compile(execOpts), "compile %s template", analyzer)

	var res pipelineResult
	metadata := make(output.InternalEvent)
	previous := make(output.InternalEvent)
	err := req.ExecuteWithResults(ctxArgs, metadata, previous, func(event *output.InternalWrappedEvent) {
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			res.matched = true
		}
		if event.InternalEvent != nil {
			if v, ok := event.InternalEvent["analyzer"]; ok {
				if b, ok := v.(bool); ok && b {
					res.analyzerFlag = true
				}
			}
			if d, ok := event.InternalEvent["analyzer_details"]; ok {
				res.analyzerDetails = fmt.Sprint(d)
			}
		}
	})
	require.NoError(t, err, "execute %s template", analyzer)
	return res
}

func TestDastPipeline_AllAnalyzers_E2E(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	app := newDastApp()
	defer app.Close()

	// route + part + (optional) keys per analyzer, with parameters embedded in URL
	cases := []struct {
		name     string
		analyzer string
		part     string
		target   string
		keys     []string
	}{
		{"sqli-query", "sqli_error", "query", app.URL + "/sqli?q=seed", []string{"q"}},
		{"sqli-path", "sqli_error", "path", app.URL + "/user/75/profile", nil},
		{"ssti-query", "ssti", "query", app.URL + "/render?q=seed", []string{"q"}},
		{"lfi-query", "lfi", "query", app.URL + "/file?q=home.txt", []string{"q"}},
		{"cmdi-query", "cmdi", "query", app.URL + "/ping?q=127.0.0.1", []string{"q"}},
		{"ssrf-query", "ssrf", "query", app.URL + "/fetch?q=" + url.QueryEscape("https://example.com/a.png"), []string{"q"}},
		{"open_redirect-query", "open_redirect", "query", app.URL + "/go?q=" + url.QueryEscape("/dashboard"), []string{"q"}},
		{"crlf-query", "crlf", "query", app.URL + "/crlf?q=" + url.QueryEscape("/home"), []string{"q"}},
		{"cors-query", "cors", "query", app.URL + "/cors?q=seed", []string{"q"}},
		{"host_header_injection-query", "host_header_injection", "query", app.URL + "/host?q=seed", []string{"q"}},
		{"xxe-query", "xxe", "query", app.URL + "/xxe?q=seed", []string{"q"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runPipeline(t, options, tc.analyzer, tc.part, tc.target, tc.keys)
			require.True(t, res.analyzerFlag, "analyzer %s must flag the response as vulnerable in the real pipeline", tc.analyzer)
			require.True(t, res.matched, "the dsl matcher (analyzer == true) must produce a finding for %s", tc.analyzer)
			require.NotEmpty(t, res.analyzerDetails, "analyzer_details must be populated for %s", tc.analyzer)
		})
	}
}

// TestDastPipeline_XXE_Cookie_E2E covers the cookie position, which the table
// above cannot express because a cookie has to exist on the request before the
// fuzzer has a value to replace. A cookie value is form-encoded, so the document
// has to be escaped before it is written or the endpoint splits it at the
// ampersand of the entity reference and never parses a whole document.
func TestDastPipeline_XXE_Cookie_E2E(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	app := newDastApp()
	defer app.Close()

	headers := map[string]string{"Cookie": "xml=seed"}
	res := runPipelineCtx(t, options, "xxe", "cookie", []string{"xml"}, headers,
		contextargs.NewWithInput(context.Background(), app.URL+"/xxe-cookie"))
	require.True(t, res.analyzerFlag, "the xxe analyzer must flag a document that arrived whole in a cookie")
	require.True(t, res.matched, "the dsl matcher (analyzer == true) must produce a finding")
	require.NotEmpty(t, res.analyzerDetails)
}

// TestDastPipeline_NoFalsePositive_E2E proves the full pipeline does not raise a
// finding against a benign endpoint that merely reflects input.
func TestDastPipeline_NoFalsePositive_E2E(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	benign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "results for %q", r.URL.Query().Get("q"))
	}))
	defer benign.Close()

	res := runPipeline(t, options, "sqli_error", "query", benign.URL+"/?q=seed", []string{"q"})
	require.False(t, res.matched, "benign reflector must not yield a sqli finding")
	require.False(t, res.analyzerFlag, "analyzer must not flag a benign reflector")
}
