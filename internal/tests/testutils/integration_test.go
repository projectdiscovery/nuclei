package testutils

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = flag.Bool("silent", false, "")

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	if out := os.Getenv("HELPER_STDOUT"); out != "" {
		fmt.Fprint(os.Stdout, out)
	}
	if errOut := os.Getenv("HELPER_STDERR"); errOut != "" {
		fmt.Fprint(os.Stderr, errOut)
	}
	code := 0
	if os.Getenv("HELPER_EXIT_CODE") == "4" {
		code = 4
	}
	os.Exit(code)
}

func TestParseResultsIncludesStderrOnFailure(t *testing.T) {
	r := NewRunner()

	t.Run("includes stderr when stdout is empty", func(t *testing.T) {
		exitErr := &exec.ExitError{Stderr: []byte("panic: grpc health failed\n")}
		_, err := r.parseResults(nil, exitErr)
		require.Error(t, err)
		require.ErrorIs(t, err, exitErr)
		require.Contains(t, err.Error(), "panic: grpc health failed")
	})

	t.Run("handles empty stderr without panic", func(t *testing.T) {
		exitErr := &exec.ExitError{}
		_, err := r.parseResults(nil, exitErr)
		require.Error(t, err)
		require.ErrorIs(t, err, exitErr)
	})

	t.Run("preserves non-exit errors", func(t *testing.T) {
		plainErr := errors.New("boom")
		_, err := r.parseResults(nil, plainErr)
		require.Error(t, err)
		require.ErrorIs(t, err, plainErr)
	})
}

func TestBareResultsIncludesChildStderr(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)

	r := NewRunner(
		WithBinaryPath(exe),
		WithBaseEnv(
			"GO_WANT_HELPER_PROCESS=1",
			"HELPER_EXIT_CODE=4",
			"HELPER_STDERR=fatal: failed to load grpc-health\n",
		),
	)
	r.DisableAutoUpdate = false
	r.AllowLocalFileAccess = false
	r.InteractionsPollDuration = ""
	r.InteractionsCooldownPeriod = ""

	_, err = r.BareResults(false, nil, "-test.run=^TestHelperProcess$")
	require.Error(t, err)
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.True(t, strings.HasPrefix(err.Error(), "exit status 4: fatal: failed to load grpc-health"), "unexpected error: %v", err)
}
