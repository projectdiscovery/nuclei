package http

import (
	"context"
	"net/http"
	"net/http/httptest"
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
// "host:" must still set the Host the server sees.
func TestRawRequestHostHeaderIsCaseInsensitive(t *testing.T) {
	for _, spelling := range []string{"Host", "host", "HOST"} {
		t.Run(spelling, func(t *testing.T) {
			var gotHost string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHost = r.Host
				_, _ = w.Write([]byte("ok"))
			}))
			defer ts.Close()

			options := testutils.DefaultOptions
			testutils.Init(options)
			request := &Request{
				ID:        "raw-host-case",
				Raw:       []string{"GET / HTTP/1.1\r\n" + spelling + ": custom.example.test\r\n\r\n"},
				Operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"ok"}}}},
			}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   "raw-host-case",
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
			})
			require.NoError(t, request.Compile(executerOpts))
			err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ts.URL), output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})
			require.NoError(t, err)
			require.Equal(t, "custom.example.test", gotHost)
		})
	}
}
