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
