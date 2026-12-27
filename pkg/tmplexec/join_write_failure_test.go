package tmplexec

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/utils/errkit"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
)

// Both errors survive the join. errkit.Append would parse the WriteFailure as a
// wrapper and keep only the sink error inside it, so the marker would be gone and
// the caller could not tell a lost record from a failed execution.
func TestJoinKeepsTheExecutionErrorAndTheWriteMarker(t *testing.T) {
	executionFailure := errors.New("context deadline exceeded")
	writeFailure := &writer.WriteFailure{Err: errors.New("no space left on device")}

	joined := joinExecutionAndWriteFailure(executionFailure, writeFailure)

	require.ErrorIs(t, joined, executionFailure)
	var failure *writer.WriteFailure
	require.ErrorAs(t, joined, &failure)
	require.False(t, writer.OnlyWriteFailures(joined), "a failed execution is not a write-only error")

	var appended *writer.WriteFailure
	require.False(t, errors.As(errkit.Append(executionFailure, writeFailure), &appended), "errkit.Append loses the marker, which is why the join is used")
}
