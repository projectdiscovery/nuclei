package utils

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/stretchr/testify/require"
)

// TestLogRequestErrorCountsARequestWithoutAnInteractshClient covers the count:
// a request that could not get an interaction URL never left, so the template
// ran less than it was asked to and the scan has to say so. Without the count a
// scan against an unreachable OAST server reads as "no results found".
func TestLogRequestErrorCountsARequestWithoutAnInteractshClient(t *testing.T) {
	// the entry carries the description the summary prints; the templates
	// package registers it at init, which this package cannot import
	const key = "interactsh-unavailable-requests"
	stats.NewEntry(key, "Found %d request[s] that could not run without an interactsh client")
	before := stats.GetValue(key)

	err := fmt.Errorf("could not evaluate helper expressions: %w", interactsh.ErrInteractshClientNotInitialized)
	countInteractshUnavailable(err)

	after := stats.GetValue(key)
	require.Equal(t, before+1, after, "a request that could not run without an interactsh client has to be counted")
}
