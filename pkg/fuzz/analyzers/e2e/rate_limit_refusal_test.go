package e2e

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/stretchr/testify/require"
)

// Every analyzer returns the scan's rate-limit refusal instead of sending its
// probe. The limiter admits the first call and refuses the next, so the refusal
// lands on the probe the analyzer would otherwise send: Analyze reports it and
// the target sees nothing after it.
func TestAnalyzersReturnTheRateLimitRefusal(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	for _, name := range []string{
		"cors", "crlf", "host_header_injection", "open_redirect", "time_delay",
		"cmdi", "lfi", "sqli_error", "ssrf", "ssti",
	} {
		t.Run(name, func(t *testing.T) {
			hits.Store(0)
			analyzer := analyzers.GetAnalyzer(name)
			require.NotNil(t, analyzer, "analyzer %q must be registered", name)

			var takes atomic.Int64
			matched, _, err := analyzer.Analyze(&analyzers.Options{
				FuzzGenerated: newGeneratedRequest(t, server.URL, "q", "1"),
				HttpClient:    newClient(false),
				// The time-delay analyzer returns early unless a delay is asked for.
				ResponseTimeDelay: 10 * time.Second,
				RateLimitTake: func() error {
					if takes.Add(1) == 1 {
						return nil
					}
					return hostratelimit.ErrLimiterStopped
				},
			})
			require.ErrorIs(t, err, hostratelimit.ErrLimiterStopped, "the refusal reaches the caller")
			require.False(t, matched, "a refused probe cannot match")
			require.LessOrEqual(t, hits.Load(), int64(1), "the target sees nothing after the refusal")
		})
	}
}
