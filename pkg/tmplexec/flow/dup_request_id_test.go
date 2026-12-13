package flow_test

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

func TestFlowRejectsDuplicateRequestID(t *testing.T) {
	setup()
	_, err := templates.Parse("testcases/flow-dup-request-id.yaml", nil, executerOpts)
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate http request id")
}

func TestFlowRejectsNumericRequestIDShadowingPosition(t *testing.T) {
	setup()
	_, err := templates.Parse("testcases/flow-numeric-id-shadow.yaml", nil, executerOpts)
	require.Error(t, err)
	require.Contains(t, err.Error(), "collides with the request at position")
}

func TestFlowAllowsNumericRequestIDAtOwnPosition(t *testing.T) {
	setup()
	_, err := templates.Parse("testcases/flow-numeric-id-own-position.yaml", nil, executerOpts)
	require.NoError(t, err)
}
