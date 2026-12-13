package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// BenchmarkRequestExecutePayloadLoop measures one execution of a template that
// sends a request per payload value. Every iteration builds the same per-target
// variables for the same target, which is what the cache on the generator is
// for.
func BenchmarkRequestExecutePayloadLoop(b *testing.B) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	b.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	values := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		values = append(values, fmt.Sprintf("value%d", i))
	}

	request := &Request{
		ID:       "bench-payload-loop",
		Method:   HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:     []string{"{{BaseURL}}/{{item}}"},
		Payloads: map[string]interface{}{"item": values},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{200},
			}},
		},
	}

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: request.ID})
	// The mock executor installs a limiter at options.RateLimit (150/s), and a
	// request waits on it inside the timed loop, which would make this
	// benchmark measure the limiter instead of request building. A nil limiter
	// lets the request through.
	if executerOpts.RateLimiter != nil {
		executerOpts.RateLimiter.Stop()
		executerOpts.RateLimiter = nil
	}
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

// BenchmarkRequestExecuteNoMatch measures one request to one target that
// matches nothing, which is the shape a template with no payloads has: it must
// not pay for a variable cache it will never read.
func BenchmarkRequestExecuteNoMatch(b *testing.B) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	b.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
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
	// The mock executor installs a limiter at options.RateLimit (150/s), and a
	// request waits on it inside the timed loop, which would make this
	// benchmark measure the limiter instead of request building. A nil limiter
	// lets the request through.
	if executerOpts.RateLimiter != nil {
		executerOpts.RateLimiter.Stop()
		executerOpts.RateLimiter = nil
	}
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
