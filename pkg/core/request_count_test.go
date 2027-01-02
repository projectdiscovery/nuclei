package core

import (
	"math"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// A template whose requests were clamped at math.MaxInt must not wrap the
// scan-wide count negative: a negative total reaches Progress.Init as a huge
// unsigned number.
func TestSelectedRequestCountSaturatesAClampedTemplate(t *testing.T) {
	templatesList := []*templates.Template{
		{TotalRequests: math.MaxInt},
		{TotalRequests: 3},
	}

	require.Equal(t, math.MaxInt, getSelectedRequestCount(templatesList, nil))
	require.Equal(t, math.MaxInt, getRequestCount(templatesList))
}

func TestSelectedRequestCountAddsOrdinaryTemplates(t *testing.T) {
	templatesList := []*templates.Template{
		{TotalRequests: 4},
		{TotalRequests: 5},
	}

	require.Equal(t, 9, getRequestCount(templatesList))
}
