package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

// Header names are case-insensitive, so a raw request that spells the header
// "host:" must still set the Host the server sees, on the standard and on the
// pipeline client.
func TestRawRequestHostHeaderIsCaseInsensitive(t *testing.T) {
	for _, pipeline := range []bool{false, true} {
		for _, spelling := range []string{"Host", "host", "HOST"} {
			name := spelling
			if pipeline {
				name += "/pipeline"
			}
			t.Run(name, func(t *testing.T) {
				var (
					mu    sync.Mutex
					hosts []string
				)
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					hosts = append(hosts, r.Host)
					mu.Unlock()
					_, _ = w.Write([]byte("ok"))
				}))
				t.Cleanup(ts.Close)

				options := testutils.DefaultOptions
				testutils.Init(options)
				request := &Request{
					ID:        "raw-host-case",
					Raw:       []string{"GET / HTTP/1.1\r\n" + spelling + ": custom.example.test\r\n\r\n"},
					Operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"ok"}}}},
				}
				if pipeline {
					request.Pipeline = true
					request.PipelineConcurrentConnections = 1
					request.PipelineRequestsPerConnection = 1
				}
				executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
					ID:   "raw-host-case",
					Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
				})
				require.NoError(t, request.Compile(executerOpts))
				err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ts.URL), output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})
				// close the server first so every handler has finished before hosts is read
				ts.Close()
				require.NoError(t, err)
				mu.Lock()
				defer mu.Unlock()
				require.NotEmpty(t, hosts)
				for _, host := range hosts {
					require.Equal(t, "custom.example.test", host)
				}
			})
		}
	}
}
