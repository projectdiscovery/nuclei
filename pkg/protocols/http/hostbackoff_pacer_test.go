package http

import (
	"net/http"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/stretchr/testify/require"
)

// notFoundRecovers lets a 404 shrink the delay, which Governor does not.
type notFoundRecovers struct{ *hostbackoff.Governor }

func (p notFoundRecovers) Observe(host string, statusCode int, retryAfter time.Duration, err error) {
	if statusCode == http.StatusNotFound {
		statusCode = http.StatusOK
	}
	p.Governor.Observe(host, statusCode, retryAfter, err)
}

func TestHostBackoffAcceptsACustomPacer(t *testing.T) {
	const target = "http://example.test/"
	delayAfterNotFound := func(governor *hostbackoff.Governor, pacer hostbackoff.Pacer) time.Duration {
		request := &Request{options: &protocols.ExecutorOptions{HostBackoff: pacer}}
		for _, status := range []int{http.StatusTooManyRequests, http.StatusNotFound} {
			request.observeHostBackoff(target, &http.Response{StatusCode: status, Header: http.Header{}}, nil)
		}
		return governor.Delay("example.test:80")
	}

	governor := hostbackoff.New(hostbackoff.Config{})
	require.Equal(t, hostbackoff.DefaultStep, delayAfterNotFound(governor, governor))

	governor = hostbackoff.New(hostbackoff.Config{})
	require.Zero(t, delayAfterNotFound(governor, notFoundRecovers{governor}))
}
