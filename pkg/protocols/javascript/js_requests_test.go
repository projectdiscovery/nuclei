package javascript

import (
	"math"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/stretchr/testify/require"
)

// The request count multiplies the generator's combinations by the ports the
// request runs on. With a total clamped at math.MaxInt, an unchecked product
// wraps negative, and a negative count reads as a scan with no work left.
func TestRequestsSaturatesAClampedGenerator(t *testing.T) {
	payloads := make(map[string]interface{}, 4)
	for _, name := range []string{"a", "b", "c", "d"} {
		payloads[name] = make([]string, 60_000)
	}
	generator, err := generators.New(payloads, generators.ClusterBombAttack, "", nil, "", nil)
	require.NoError(t, err)
	require.Equal(t, math.MaxInt, generator.NewIterator().Total(), "the total is clamped")

	request := &Request{Args: map[string]interface{}{"Port": "80,443"}, generator: generator}
	require.Equal(t, math.MaxInt, request.Requests())
}

func TestRequestsCountsAnOrdinaryTemplate(t *testing.T) {
	request := &Request{Args: map[string]interface{}{"Port": "80,443"}}

	require.Equal(t, 2, request.Requests())
}

// A precondition adds one more run per port on top of the combinations, and that
// addition wraps too when the total is clamped: the count has to stay readable.
func TestRequestsSaturatesAClampedGeneratorWithAPrecondition(t *testing.T) {
	payloads := make(map[string]interface{}, 4)
	for _, name := range []string{"a", "b", "c", "d"} {
		payloads[name] = make([]string, 60_000)
	}
	generator, err := generators.New(payloads, generators.ClusterBombAttack, "", nil, "", nil)
	require.NoError(t, err)

	request := &Request{PreCondition: "true", Args: map[string]interface{}{"Port": "80,443"}, generator: generator}
	require.Equal(t, math.MaxInt, request.Requests())
}

// The per-port count used when a port is skipped saturates the same way.
func TestRequestsPerPortSaturatesAClampedGeneratorWithAPrecondition(t *testing.T) {
	payloads := make(map[string]interface{}, 4)
	for _, name := range []string{"a", "b", "c", "d"} {
		payloads[name] = make([]string, 60_000)
	}
	generator, err := generators.New(payloads, generators.ClusterBombAttack, "", nil, "", nil)
	require.NoError(t, err)

	request := &Request{PreCondition: "true", generator: generator}
	require.Equal(t, math.MaxInt, request.requestsPerPort())
}
