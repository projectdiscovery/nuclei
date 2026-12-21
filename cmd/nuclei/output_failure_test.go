package main

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestOutputFailureIgnoresAnInterruptedScan covers the end of a Ctrl-C scan
// with -o: the signal handler closes the output file while results are still
// unwinding, the writer records os.ErrClosed, and the run must not turn that
// into a fatal output error. A run that was not interrupted still fails.
func TestOutputFailureIgnoresAnInterruptedScan(t *testing.T) {
	errClosed := errors.New("could not write to output: file already closed")

	require.NoError(t, outputFailure(errClosed, true),
		"an interrupted scan records os.ErrClosed, which is the interrupt")
	require.ErrorIs(t, outputFailure(errClosed, false), errClosed,
		"a run that was not interrupted still fails on an incomplete output")
	require.ErrorIs(t, outputFailure(os.ErrClosed, false), os.ErrClosed)
	require.NoError(t, outputFailure(nil, false))
}
