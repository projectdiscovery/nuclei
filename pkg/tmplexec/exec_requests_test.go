package tmplexec

import (
	"math"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/stretchr/testify/require"
)

// clampedRequest is a block whose request count is already at the clamp.
type clampedRequest struct {
	protocols.Request
}

func (clampedRequest) Requests() int { return math.MaxInt }

// TestTemplateExecuterRequestsSaturates covers the sum a template makes over its
// blocks: two clamped blocks wrapped to -2, and that total is what the stats
// events and the plan report as the requests a template will run.
func TestTemplateExecuterRequestsSaturates(t *testing.T) {
	executer := &TemplateExecuter{requests: []protocols.Request{clampedRequest{}, clampedRequest{}}}
	require.Equal(t, math.MaxInt, executer.Requests(), "the sum of two clamped blocks clamps")

	single := &TemplateExecuter{requests: []protocols.Request{clampedRequest{}}}
	require.Equal(t, math.MaxInt, single.Requests())
}
