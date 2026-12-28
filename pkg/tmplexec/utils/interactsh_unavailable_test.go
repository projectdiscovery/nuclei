package utils

import (
	"context"
	"fmt"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/stretchr/testify/require"
)

// TestLogRequestErrorCountsARequestWithoutAnInteractshClient covers the count:
// a request that could not get an interaction URL never left, so its template
// ran less than it was asked to. Without the count a scan against an
// unreachable OAST server reads as "no results found".
func TestLogRequestErrorCountsARequestWithoutAnInteractshClient(t *testing.T) {
	// the entry carries the description the summary prints; the templates
	// package registers it at init, which this package cannot import
	const key = "interactsh-unavailable-requests"
	stats.NewEntry(key, "Found %d request[s] that could not run without an interactsh client")
	before := stats.GetValue(key)

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "127.0.0.1"))
	err := fmt.Errorf("could not evaluate helper expressions: %w", interactsh.ErrInteractshClientNotInitialized)
	LogRequestError(ctx, "oast-template", err)

	require.Equal(t, before+1, stats.GetValue(key),
		"a request that could not run without an interactsh client has to be counted")
}

// TestLogRequestErrorIgnoresOtherErrors keeps the count meaning what it says:
// an unrelated request error is not a request that could not run for want of an
// interaction URL.
func TestLogRequestErrorIgnoresOtherErrors(t *testing.T) {
	const key = "interactsh-unavailable-requests"
	stats.NewEntry(key, "Found %d request[s] that could not run without an interactsh client")

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "127.0.0.1"))
	LogRequestError(ctx, "plain-template", fmt.Errorf("connection refused"))

	require.Equal(t, int64(0), stats.GetValue(key),
		"an error that is not the missing interactsh client must not be counted")
}
