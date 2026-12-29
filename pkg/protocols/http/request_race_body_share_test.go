package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

const raceBodySize = 4 << 20

// TestRaceBlockHoldsOneBody measures the memory a race block holds per copy.
// The copies are the same request sent together, so the block needs one body
// between them; a copy that keeps its own holds one body each for the length of
// the send, which a large body multiplies by the copy count.
func TestRaceBlockHoldsOneBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	single := peakHeapOfRaceBlock(t, server.URL, 1)
	block := peakHeapOfRaceBlock(t, server.URL, 8)
	perCopy := (block - single) / 7

	t.Logf("peak heap: one copy %d bytes, eight copies %d bytes, each extra copy %d bytes (one body is %d)",
		single, block, perCopy, raceBodySize)
	require.Less(t, perCopy, uint64(raceBodySize/2),
		"an extra copy of a race block does not hold another body")
}

func peakHeapOfRaceBlock(t *testing.T, target string, copies int) uint64 {
	t.Helper()

	body := strings.Repeat("a", raceBodySize)
	request := &httpprotocol.Request{
		ID:                 "race-shared-body",
		Method:             httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPPost},
		Raw:                []string{"POST / HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Length: " + strconv.Itoa(raceBodySize) + "\r\n\r\n" + body},
		Threads:            copies,
		Race:               true,
		RaceNumberRequests: copies,
	}
	compileWithCache(t, request, newDownHostErrorsCache(false))

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)

	var peak atomic.Uint64
	peak.Store(base.HeapInuse)
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		var sample runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				// Collect first, so the sample is memory the block holds rather
				// than the garbage its rendering left behind.
				runtime.GC()
				runtime.ReadMemStats(&sample)
				for {
					seen := peak.Load()
					if sample.HeapInuse <= seen || peak.CompareAndSwap(seen, sample.HeapInuse) {
						break
					}
				}
			}
		}
	}()

	_, err := executeSkippable(request, target)
	close(done)
	require.NoError(t, err)

	return peak.Load() - base.HeapInuse
}
