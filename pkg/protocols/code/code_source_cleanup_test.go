//go:build linux || darwin

package code

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// TestCodeProtocolReleasesItsSourceFile checks that compiling a code request
// and running it twice leaves nothing in the temporary directory: neither the
// template source nor the input of a run may outlive that run.
func TestCodeProtocolReleasesItsSourceFile(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	request, info := newTestRequest(t, []string{"sh"}, "echo hi")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.TemporaryDirectory = dir

	require.NoError(t, request.Compile(executerOpts))

	// the source is written per run, so a second target must work as well
	for range 2 {
		var got output.InternalEvent
		err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ""), nil, nil,
			func(event *output.InternalWrappedEvent) {
				got = event.InternalEvent
			})
		require.NoError(t, err)
		require.Equal(t, "hi", got["response"])
	}

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	require.Empty(t, names, "compiling and running a code request must not leave its source file behind")
}

// TestCodeProtocolKeepsSourceUntilTimedOutRunEnds checks that a timed-out run
// still owns its source file until the worker exits, and that the file is
// removed once the run ends.
func TestCodeProtocolKeepsSourceUntilTimedOutRunEnds(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.SetTimeouts(&types.Timeouts{CodeExecutionTimeout: 100 * time.Millisecond})
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	// The worker blocks on a gate the test opens, so the source is checked while
	// the run is provably still alive rather than after a fixed sleep that a
	// slow goroutine can outlast. gozero runs the source under exec.CommandContext
	// and kills the shell when the timeout fires, so the gate loop runs in a
	// child shell that keeps the pipes open until the gate appears.
	gate := filepath.Join(t.TempDir(), "gate")
	// Registered before anything can fail: a worker blocked on the gate would
	// outlive the assertion that failed and hold the source file until the
	// binary exits.
	t.Cleanup(func() { _ = os.WriteFile(gate, nil, 0o600) })
	request, info := newTestRequest(t, []string{"sh"}, "sh -c 'until [ -e \""+gate+"\" ]; do sleep 0.05; done' & wait")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.TemporaryDirectory = dir

	require.NoError(t, request.Compile(executerOpts))

	const inputValue = "timed-out-run-input"
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), inputValue), nil, nil,
		func(event *output.InternalWrappedEvent) {})
	// a run that never finished is not a result: it reports the stop rather than
	// matching the output it happened to have
	require.ErrorIs(t, err, context.DeadlineExceeded)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	hasSource := false
	hasInput := false
	for _, entry := range entries {
		content, err := os.ReadFile(dir + "/" + entry.Name())
		require.NoError(t, err)
		switch string(content) {
		case request.Source:
			hasSource = true
		case inputValue:
			hasInput = true
		}
	}
	require.True(t, hasSource, "the source file must stay until the timed-out run finishes")
	require.True(t, hasInput, "the input file must stay until the timed-out run finishes")

	// Opening the gate is what ends the run, so the removal below is the
	// worker's own cleanup and not a race with it.
	require.NoError(t, os.WriteFile(gate, nil, 0o600))

	require.Eventually(t, func() bool {
		entries, err := os.ReadDir(dir)
		return err == nil && len(entries) == 0
	}, 5*time.Second, 20*time.Millisecond, "the source file must be removed once the run ends")
}
