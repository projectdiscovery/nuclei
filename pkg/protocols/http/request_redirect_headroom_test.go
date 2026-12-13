package http

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func newHeadroomRequest(t *testing.T) *Request {
	t.Helper()

	return &Request{
		Redirects: true,
		options: &protocols.ExecutorOptions{Options: &types.Options{
			RateLimit:         1,
			RateLimitDuration: time.Second,
		}},
	}
}

// The client follows ten redirects when neither the template nor the options
// name a cap, and its own timeout is extended for each of them. The send
// deadline has to carry the same allowance.
func TestRedirectRateLimitHeadroomUsesClientDefaultCap(t *testing.T) {
	t.Parallel()

	request := newHeadroomRequest(t)
	generated := &generatedRequest{sendTimeout: 5 * time.Second}

	request.addRedirectRateLimitHeadroom(generated)

	require.Equal(t, 15*time.Second, generated.sendTimeout,
		"the send deadline has no allowance for the ten hops the client will follow")
}

// Fuzzing builds its requests without a send deadline, and the client timeout
// is then the only bound. Turning that into a deadline that holds nothing but
// redirect headroom cuts the exchange short.
func TestRedirectRateLimitHeadroomLeavesAbsentDeadlineAlone(t *testing.T) {
	t.Parallel()

	request := newHeadroomRequest(t)
	request.MaxRedirects = 1
	generated := &generatedRequest{}

	request.addRedirectRateLimitHeadroom(generated)

	require.Zero(t, generated.sendTimeout,
		"a request with no send deadline must not gain a headroom-only one")
}
