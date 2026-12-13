package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"moul.io/http2curl"
)

func BenchmarkRequestExecuteNoMatch(b *testing.B) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	b.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>" + strings.Repeat("filler ", 128) + "hello nuclei</body></html>"))
	}))
	defer server.Close()

	request := &Request{
		ID:     "bench-no-match",
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/bench"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{404},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: request.ID})
	if err := request.Compile(executerOpts); err != nil {
		b.Fatal(err)
	}
	input := contextargs.NewWithInput(context.Background(), server.URL)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := request.ExecuteWithResults(input, make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRequestExecuteWithResults(b *testing.B) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	b.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>" + strings.Repeat("filler ", 128) + "hello nuclei</body></html>"))
	}))
	defer server.Close()

	request := &Request{
		ID:     "bench-request",
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/bench"},
		Headers: map[string]string{
			"X-Bench-1": "one",
			"X-Bench-2": "two",
			"X-Bench-3": "three",
		},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{
				{
					Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
					Status: []int{200},
				},
				{
					Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Part:  "body",
					Words: []string{"hello nuclei"},
				},
			},
		},
	}

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID: request.ID,
	})
	if err := request.Compile(executerOpts); err != nil {
		b.Fatal(err)
	}

	input := contextargs.NewWithInput(context.Background(), server.URL)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := request.ExecuteWithResults(input, make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCurlCommandPerRequest measures the curl command that
// executeRequest builds for every request it sends (request.go:2248-2267),
// before the matchers have run and without knowing whether the request will
// produce a result.
func BenchmarkCurlCommandPerRequest(b *testing.B) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com/api/v1/items?limit=10&page=2", nil)
	if err != nil {
		b.Fatal(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; nuclei)")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("X-Bench-1", "one")
	req.Header.Set("X-Bench-2", "two")
	req.Header.Set("Cookie", "session=abc123; theme=dark")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clone := req.Clone(req.Context())
		command, err := http2curl.GetCurlCommand(clone)
		if err != nil {
			b.Fatal(err)
		}
		_ = command.String()
	}
}
