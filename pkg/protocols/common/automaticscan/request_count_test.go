package automaticscan

import (
	"math"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// A template whose request count was clamped at math.MaxInt keeps the
// automatic scan total at the largest int instead of wrapping it negative.
func TestGetRequestCountSaturatesAClampedTemplate(t *testing.T) {
	count := getRequestCount([]*templates.Template{{TotalRequests: math.MaxInt}, {TotalRequests: 3}})
	require.Equal(t, math.MaxInt, count)
}
