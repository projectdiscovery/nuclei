package http

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// BenchmarkRequestExecute measures the cost of one http request end to end: the
// template is compiled once, as it is in a scan, and each iteration sends it to a
// local server. The rate limit is off so the measurement is the request path.
func BenchmarkRequestExecute(b *testing.B) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello world, this is a small body used by the benchmark")
	}))
	defer ts.Close()

	options := testutils.DefaultOptions.Copy()
	options.RateLimit = -1
	options.RateLimitDuration = time.Second
	// the CLI default, so the pre-send dump takes the capped path it takes in a
	// scan; with 0 both dumps take the capacity path and the benchmark measures
	// a path the default configuration does not use for the first dump
	options.RequestSaveSize = 32 * 1024
	options.SetTimeouts(&types.Timeouts{DialTimeout: time.Second, HttpTimeout: 5 * time.Second})
	testutils.Init(options)

	request := &Request{
		ID:     "bench",
		Path:   []string{"{{BaseURL}}/x?a=1&b=2"},
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"hello"},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "bench"},
	})
	if err := request.Compile(executerOpts); err != nil {
		b.Fatal(err)
	}
	input := contextargs.NewWithInput(context.Background(), ts.URL)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		err := request.ExecuteWithResults(input, make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
		if err != nil {
			b.Fatal(err)
		}
	}
}
