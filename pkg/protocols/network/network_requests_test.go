package network

import (
	"math"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/stretchr/testify/require"
)

// clampedGenerator returns a generator whose combination count is clamped at
// math.MaxInt, the way a template with several large payload sets produces one.
func clampedGenerator(t *testing.T) *generators.PayloadGenerator {
	t.Helper()
	payloads := make(map[string]interface{}, 4)
	for _, name := range []string{"a", "b", "c", "d"} {
		payloads[name] = make([]string, 60_000)
	}
	generator, err := generators.New(payloads, generators.ClusterBombAttack, "", nil, "", nil)
	require.NoError(t, err)
	require.Equal(t, math.MaxInt, generator.NewIterator().Total(), "the total is clamped")
	return generator
}

// The request count multiplies the addresses, the ports and the generator's
// combinations. With a clamped total, an unchecked product wraps negative, and
// a negative count reads as a scan with no work left.
func TestRequestsSaturatesAClampedGenerator(t *testing.T) {
	request := &Request{
		Address:   []string{"{{Host}}:{{Port}}", "{{Host}}"},
		ports:     []string{"80", "443"},
		generator: clampedGenerator(t),
	}

	require.Equal(t, math.MaxInt, request.Requests())
}

func TestRequestsCountsAnOrdinaryTemplate(t *testing.T) {
	request := &Request{Address: []string{"{{Host}}:{{Port}}"}, ports: []string{"80", "443"}}

	require.Equal(t, 2, request.Requests())
}

// Ports the request never sends to count as processed. With a clamped
// generator, the unsent count saturates instead of wrapping negative, which
// would skip the progress update for every abandoned request.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestUnstartedPortsSaturateAClampedGenerator(t *testing.T) {
	request := &Request{
		Address: []string{addressTemplate},
		Port:    strings.Join(serverPorts(t, []bool{false, false}), ","),
		Inputs:  []*Input{{Data: pingData}},
		Threads: 1,
	}
	compileWithCache(t, request)
	request.generator = clampedGenerator(t)
	progress := countRequests(request)

	_, err := executeCounting(request, "127.0.0.1")

	require.Error(t, err)
	require.Equal(t, int64(math.MaxInt), progress.requests.Load())
}
