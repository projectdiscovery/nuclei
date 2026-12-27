package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

// A Retry-After resend runs inside the request's admission, so the ticket must
// still report the refused attempt: the endpoint strained, and the time since
// admission includes the wait. The limiter cuts its limit on an overload and
// would keep it on a clean sample.
func TestRetryAfterResendReleasesTicketAsOverload(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Retries = 1
	options.RateLimit = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "retry-after-admission",
		Path:       []string{"{{BaseURL}}/"},
		Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
		RetryAfter: true,
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	limiter := hostlimit.New(hostlimit.Config{Initial: 8, Min: 1, Max: 8})
	executerOpts.HostLimit = limiter
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
	require.NoError(t, err)

	require.Equal(t, int32(2), hits.Load(), "the 429 must be sent again once")
	require.Equal(t, 4, limiter.Limit(server.Listener.Addr().String()),
		"the refused attempt must cut the limit even though the resend answered 200")
}
