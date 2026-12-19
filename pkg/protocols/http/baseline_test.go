package http

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/baseline"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestBaselineContextKeyScopesAuthentication(t *testing.T) {
	const baseURL = "https://example.com"
	input := contextargs.NewWithInput(t.Context(), baseURL)

	req, err := retryablehttp.NewRequest(http.MethodGet, baseURL+"/control", nil)
	require.NoError(t, err)
	plainKey := baselineContextKey(baseURL, req, input)

	req.Header.Set("Authorization", "Bearer token")
	authKey := baselineContextKey(baseURL, req, input)
	require.NotEqual(t, plainKey, authKey)

	input.CookieJar.SetCookies(req.Request.URL, []*http.Cookie{{Name: "session", Value: "one"}})
	cookieKey := baselineContextKey(baseURL, req, input)
	require.NotEqual(t, authKey, cookieKey)

	req.RawQuery = "api_key=secret"
	queryKey := baselineContextKey(baseURL, req, input)
	require.NotEqual(t, cookieKey, queryKey)

	input.MetaInput.CustomIP = "192.0.2.10"
	pinnedKey := baselineContextKey(baseURL, req, input)
	require.NotEqual(t, queryKey, pinnedKey)

	input.MetaInput.CustomIP = "192.0.2.11"
	require.NotEqual(t, pinnedKey, baselineContextKey(baseURL, req, input))
}

func newBaselineTestRequest(t *testing.T, request *Request) *Request {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "baseline-test",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "baseline test"},
	})
	executerOpts.BaselineCache = baseline.New()
	require.NoError(t, request.Compile(executerOpts))
	return request
}

func TestBaselineReplayConcurrentUsesCache(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "baseline token-123")
	}))
	t.Cleanup(ts.Close)

	request := newBaselineTestRequest(t, &Request{
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:   "",
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{200},
			}},
			Extractors: []*extractors.Extractor{{
				Name:  "token",
				Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Part:  "body",
				Regex: []string{`token-\d+`},
			}},
		},
	})
	input := contextargs.NewWithInput(t.Context(), ts.URL)
	require.True(t, request.baselineMatched(input, nil), "warm the per-host baseline cache")

	var unmatched atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 5 {
				if !request.baselineMatched(input, nil) {
					unmatched.Add(1)
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	require.Zero(t, unmatched.Load(), "every concurrent replay must match the cached baseline")
}
