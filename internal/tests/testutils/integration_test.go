package testutils

import (
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// A case that fails before printing a result says why it failed: the child's
// standard error reaches the error the suite reports, instead of an exit status
// and nothing else. CI runs without -debug, which is the path exercised here.
func TestFailedCommandKeepsChildStderr(t *testing.T) {
	runner := NewRunner()
	output, err := runner.runCommand(false, os.Args[0], func(cmd *exec.Cmd) {
		cmd.Args = []string{os.Args[0], "-test.run=TestHelperProcess", "--"}
		cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1")
	})
	require.Error(t, err)

	_, got := runner.parseResults(output, err)
	require.Error(t, got)
	require.Contains(t, got.Error(), "the child says why")
}

// TestHelperProcess is not a test: it stands in for nuclei when the test above
// re-runs this binary.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	fmt.Fprintln(os.Stderr, "the child says why")
	os.Exit(4)
}
