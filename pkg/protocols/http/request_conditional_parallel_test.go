package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tarunKoyalwar/goleak"

	"github.com/projectdiscovery/utils/memguardian"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// TestPayloadThreadsWithDynamicExtractor verifies that multi-request templates
// using internal dynamic extractors (e.g. CSRF token extraction) and payloads
// execute payload groups concurrently when payload-threads > 0 while keeping
// extracted values isolated per payload group.
//
//nolint:paralleltest // testutils.Init state is shared
func TestPayloadThreadsWithDynamicExtractor(t *testing.T) {
	const workers = 4
	var (
		inFlight atomic.Int32
		bothSeen sync.Once
	)
	release := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			user := r.URL.Query().Get("user")
			if inFlight.Add(1) >= 2 {
				bothSeen.Do(func() { close(release) })
			}
			select {
			case <-release:
			case <-time.After(2 * time.Second):
			}
			inFlight.Add(-1)
			_, _ = fmt.Fprintf(w, "csrf=%s_tok", user)
		case "/login":
			user := r.URL.Query().Get("user")
			pass := r.URL.Query().Get("pass")
			tok := r.URL.Query().Get("tok")
			if tok != user+"_tok" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if user == "alice" && pass == "secret" {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, "WELCOME_ALICE")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(server.Close)

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID: "payload-threads-dynamic-extractor",
		Raw: []string{
			"GET /token?user={{username}} HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n",
			"GET /login?user={{username}}&pass={{password}}&tok={{csrf}} HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n",
		},
		AttackType: generators.AttackTypeHolder{Value: generators.ClusterBombAttack},
		Payloads: map[string]any{
			"username": []string{"bob", "alice"},
			"password": []string{"wrong", "secret"},
		},
		PayloadThreads: workers,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"WELCOME_ALICE"},
			}},
			Extractors: []*extractors.Extractor{{
				Name:       "csrf",
				Internal:   true,
				Part:       "body",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"csrf=([a-z_]+)"},
				RegexGroup: 1,
			}},
		},
	}
	progress := compileWithCache(t, request, newDownHostErrorsCache(false))
	disableLowMemoryWarning(t)
	require.Zero(t, request.Threads)

	var (
		mu      sync.Mutex
		matches []string
	)
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				mu.Lock()
				matches = append(matches, fmt.Sprint(event.OperatorsResult.PayloadValues["username"])+":"+fmt.Sprint(event.OperatorsResult.PayloadValues["password"]))
				mu.Unlock()
			}
		},
	)
	require.NoError(t, err)
	select {
	case <-release:
	default:
		t.Fatal("expected at least two payload combinations to run /token concurrently")
	}
	require.Equal(t, []string{"alice:secret"}, matches)
	require.Equal(t, int64(request.Requests()), progress.requests.Load())
}

// TestPayloadThreadsIsolateCookieJars verifies that cookies set during step 1
// of one payload group do not leak into step 2 of another concurrent payload group.
//
//nolint:paralleltest // testutils.Init state is shared
func TestPayloadThreadsIsolateCookieJars(t *testing.T) {
	var mismatch atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := r.URL.Query().Get("user")
		switch r.URL.Path {
		case "/session":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: user + "_sid", Path: "/"})
			time.Sleep(15 * time.Millisecond)
			_, _ = fmt.Fprintf(w, "tok=%s_tok", user)
		case "/submit":
			c, err := r.Cookie("sid")
			if err != nil || c.Value != user+"_sid" {
				mismatch.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.URL.Query().Get("tok") != user+"_tok" {
				mismatch.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if user == "u3" {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, "MATCH_U3")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(server.Close)

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID: "payload-threads-cookie-isolation",
		Raw: []string{
			"GET /session?user={{user}} HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n",
			"GET /submit?user={{user}}&tok={{tok}} HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n",
		},
		AttackType: generators.AttackTypeHolder{Value: generators.PitchForkAttack},
		Payloads: map[string]any{
			"user": []string{"u1", "u2", "u3", "u4", "u5", "u6"},
		},
		PayloadThreads: 6,
		CookieReuse:    true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"MATCH_U3"},
			}},
			Extractors: []*extractors.Extractor{{
				Name:       "tok",
				Internal:   true,
				Part:       "body",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"tok=([a-z0-9_]+)"},
				RegexGroup: 1,
			}},
		},
	}
	compileWithCache(t, request, newDownHostErrorsCache(false))
	disableLowMemoryWarning(t)

	var matched atomic.Int32
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched.Add(1)
			}
		},
	)
	require.NoError(t, err)
	require.Zero(t, mismatch.Load(), "cookie jar or dynamic token leaked across concurrent payload groups")
	require.Equal(t, int32(1), matched.Load())
}

// TestPayloadThreadsWithPathRequests verifies multi-request Path templates work
// concurrently with payload-threads and dynamic extractors.
//
//nolint:paralleltest // testutils.Init state is shared
func TestPayloadThreadsWithPathRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/step1":
			_, _ = fmt.Fprintf(w, "nonce=%s_n", r.URL.Query().Get("user"))
		case "/step2":
			if r.URL.Query().Get("user") == "alice" && r.URL.Query().Get("nonce") == "alice_n" {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, "PATH_OK")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(server.Close)

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID:             "payload-threads-path",
		Method:         methodGet(),
		Path:           []string{"{{BaseURL}}/step1?user={{user}}", "{{BaseURL}}/step2?user={{user}}&nonce={{nonce}}"},
		AttackType:     generators.AttackTypeHolder{Value: generators.PitchForkAttack},
		Payloads:       map[string]any{"user": []string{"bob", "alice", "eve"}},
		PayloadThreads: 3,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"PATH_OK"},
			}},
			Extractors: []*extractors.Extractor{{
				Name:       "nonce",
				Internal:   true,
				Part:       "body",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"nonce=([a-z_]+)"},
				RegexGroup: 1,
			}},
		},
	}
	progress := compileWithCache(t, request, newDownHostErrorsCache(false))

	var matched atomic.Int32
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched.Add(1)
			}
		},
	)
	require.NoError(t, err)
	require.Equal(t, int32(1), matched.Load())
	require.Equal(t, int64(request.Requests()), progress.requests.Load())
}

// TestPayloadThreadsDynamicExtractorStopAtFirstMatchAndNoLeaks verifies
// StopAtFirstMatch, progress accounting, and zero goroutine leaks when using
// payload-threads with dynamic extractors.
//
//nolint:paralleltest // testutils.Init and goleak share global state
func TestPayloadThreadsDynamicExtractorStopAtFirstMatchAndNoLeaks(t *testing.T) {
	ignoreExisting := goleak.IgnoreCurrent()
	t.Cleanup(func() {
		goleak.VerifyNone(t,
			ignoreExisting,
			goleak.IgnoreAnyContainingPkg("go.opencensus.io/stats/view"),
			goleak.IgnoreAnyContainingPkg("github.com/syndtr/goleveldb"),
			goleak.IgnoreAnyContainingPkg("github.com/projectdiscovery/rod"),
			goleak.IgnoreAnyContainingPkg("github.com/projectdiscovery/interactsh/pkg/server"),
			goleak.IgnoreAnyContainingPkg("github.com/projectdiscovery/interactsh/pkg/client"),
			goleak.IgnoreAnyContainingPkg("github.com/projectdiscovery/ratelimit"),
			goleak.IgnoreAnyFunction("github.com/syndtr/goleveldb/leveldb/util.(*BufferPool).drain"),
			goleak.IgnoreAnyFunction("github.com/syndtr/goleveldb/leveldb.(*DB).compactionError"),
			goleak.IgnoreAnyFunction("github.com/syndtr/goleveldb/leveldb.(*DB).mpoolDrain"),
			goleak.IgnoreAnyFunction("github.com/syndtr/goleveldb/leveldb.(*DB).tCompaction"),
			goleak.IgnoreAnyFunction("github.com/syndtr/goleveldb/leveldb.(*DB).mCompaction"),
			goleak.IgnoreAnyContainingPkg("github.com/hashicorp/golang-lru/v2/expirable"),
			goleak.IgnoreAnyFunction("net/http.(*persistConn).writeLoop"),
			goleak.IgnoreAnyFunction("net/http.(*persistConn).readLoop"),
		)
	})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tok":
			_, _ = fmt.Fprint(w, "tok=ok")
		case "/check":
			time.Sleep(10 * time.Millisecond)
			_, _ = fmt.Fprint(w, "HIT")
		}
	}))
	defer server.Close()

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID: "payload-threads-dynamic-spm",
		Raw: []string{
			"GET /tok?v={{v}} HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n",
			"GET /check?v={{v}}&t={{tok}} HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n",
		},
		AttackType:       generators.AttackTypeHolder{Value: generators.PitchForkAttack},
		Payloads:         map[string]any{"v": []string{"1", "2", "3", "4", "5", "6", "7", "8"}},
		PayloadThreads:   3,
		StopAtFirstMatch: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"HIT"},
			}},
			Extractors: []*extractors.Extractor{{
				Name:       "tok",
				Internal:   true,
				Part:       "body",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Regex:      []string{"tok=([a-z]+)"},
				RegexGroup: 1,
			}},
		},
	}
	progress := compileWithCache(t, request, newDownHostErrorsCache(false))

	var matches atomic.Int32
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matches.Add(1)
			}
		},
	)
	require.NoError(t, err)
	require.Equal(t, int32(1), matches.Load())
	require.Equal(t, int64(request.Requests()), progress.requests.Load())
}

func disableLowMemoryWarning(t *testing.T) {
	t.Helper()
	if memguardian.DefaultMemGuardian != nil {
		previousWarning := memguardian.DefaultMemGuardian.Warning.Swap(false)
		t.Cleanup(func() { memguardian.DefaultMemGuardian.Warning.Store(previousWarning) })
	}
}
