package http

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// The send that reverts a wrong https correction runs under the send timeout
// like every other send. A plain-http host that accepts the connection and never
// answers has to end the request within that timeout, not hold it until the
// caller gives up.
func TestARevertedSendIsBoundedByTheSendTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	// accept every connection and hold it open without a byte in return
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				<-done
				_ = conn.Close()
			}()
		}
	}()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.RestrictLocalNetworkAccess = false
	options.Timeout = 1
	// a rate limit moves the redirect chain's clock from the client to the
	// request's send deadline, which is the one under test
	options.RateLimit = 1000
	// no other clock may bound the send before the send timeout does
	options.SetTimeouts(&types.Timeouts{
		DialTimeout:               time.Minute,
		TcpReadTimeout:            time.Minute,
		HttpTimeout:               time.Minute,
		HttpResponseHeaderTimeout: time.Minute,
	})
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	target := "http://" + listener.Addr().String()
	// the host is wrongly believed to need https, so the first send goes out
	// over https and fails, and the revert sends plain http
	httpclientpool.GetHTTPToHTTPSPortTracker(options).RecordHTTPToHTTPSPort(target + "/start")

	request := &Request{
		ID:        "revert-timeout",
		Method:    HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:      []string{"{{BaseURL}}/start"},
		Redirects: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
			Status: []int{200},
		}}},
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOptions))

	// The caller's own limit is far wider than the send timeout, so a send
	// without a deadline is told apart from one that has it.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	started := time.Now()
	_ = request.ExecuteWithResults(
		contextargs.NewWithInput(ctx, target),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(*output.InternalWrappedEvent) {},
	)
	require.Less(t, time.Since(started), 12*time.Second,
		"the reverted send ran without the send timeout and held the request until the caller gave up")
}
