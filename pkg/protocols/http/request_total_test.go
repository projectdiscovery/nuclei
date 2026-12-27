package http

import (
	"fmt"
	"math"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// the total the http generator reports is a count of requests: multiplying a
// request count by a clusterbomb total that is already at the largest int
// wrapped it negative on 32-bit builds, and the count that reaches progress and
// the caller has to stay a count
func TestTotalDoesNotWrapWithTwoPaths(t *testing.T) {
	values := make([]string, 1300)
	for i := range values {
		values[i] = fmt.Sprintf("v%d", i)
	}
	payloads := map[string]interface{}{"a": values, "b": values, "c": values}
	generator, err := generators.New(payloads, generators.ClusterBombAttack, "", disk.NewCatalog(""), "", &types.Options{})
	require.NoError(t, err)

	r := &requestGenerator{
		request:         &Request{Path: []string{"/a", "/b"}},
		payloadIterator: generator.NewIterator(),
	}

	total := r.Total()
	require.Greater(t, total, 0, "the total of two paths over %d combinations wrapped negative", len(values)*len(values)*len(values))
	if strconv.IntSize == 64 {
		require.Equal(t, 2*len(values)*len(values)*len(values), total)
	} else {
		require.Equal(t, math.MaxInt, total)
	}
}
