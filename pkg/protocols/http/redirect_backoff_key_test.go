package http

import (
	"net/http"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/stretchr/testify/require"
)

// A request that follows a redirect gets its final response from the redirect
// target. A 429 there is that host asking for less traffic, not the origin,
// which answered with a redirect and never complained.
func TestRedirectedBackoffLandsOnTheHostThatAnswered(t *testing.T) {
	g := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond})
	req := &Request{options: &protocols.ExecutorOptions{HostBackoff: g}}
	origin := "http://origin.example/start"
	target := "http://edge.example/limited"

	final, err := http.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Request: final}

	req.observeHostBackoff(origin, resp, nil)

	require.Zero(t, g.Delay(hostratelimit.NormalizeHostPort(origin)),
		"the origin only redirected; it did not ask for less traffic")
	require.Equal(t, 100*time.Millisecond, g.Delay(hostratelimit.NormalizeHostPort(target)),
		"the host that answered 429 has to earn the delay")
}

// The http-to-https correction rewrites the scheme of the same host before the
// send. The wait used the original key, so the outcome has to land there too,
// or the delay the host earned never paces the next request.
func TestSchemeCorrectedBackoffStaysOnTheOriginKey(t *testing.T) {
	g := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond})
	req := &Request{options: &protocols.ExecutorOptions{HostBackoff: g}}
	origin := "http://example.com/x"
	corrected := "https://example.com/x"

	final, err := http.NewRequest(http.MethodGet, corrected, nil)
	require.NoError(t, err)
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Request: final}

	req.observeHostBackoff(origin, resp, nil)

	require.Equal(t, 100*time.Millisecond, g.Delay(hostratelimit.NormalizeHostPort(origin)),
		"a scheme correction is the same host, so the wait key keeps the delay")
}
