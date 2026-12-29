package utils

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"bytes"
	"context"
	"errors"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// fakeRequest is a block that sends nothing, records the previous event it was
// handed and returns err.
type fakeRequest struct {
	protocols.Request

	protocolType templateTypes.ProtocolType
	err          error
	previous     output.InternalEvent
	calls        int
}

func (r *fakeRequest) Type() templateTypes.ProtocolType { return r.protocolType }

func (r *fakeRequest) GetID() string { return "block" }

func (r *fakeRequest) Requests() int { return 1 }

func (r *fakeRequest) ExecuteWithResults(
	_ *contextargs.Context, _ output.InternalEvent, previous output.InternalEvent, callback protocols.OutputEventCallback,
) error {
	r.calls++
	r.previous = previous
	callback(&output.InternalWrappedEvent{InternalEvent: output.InternalEvent{"host": "h"}})

	return r.err
}

// captureLogs sends gologger warnings to the returned buffer for the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	var logged bytes.Buffer

	gologger.DefaultLogger.SetWriter(&utilsCaptureWriter{Buffer: &logged})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	return &logged
}

type utilsCaptureWriter struct{ Buffer *bytes.Buffer }

func (w *utilsCaptureWriter) Write(data []byte, _ levels.Level) { w.Buffer.Write(data) }

func newTestRunner(t *testing.T, logFailures bool, requests ...protocols.Request) *Runner {
	t.Helper()

	options := &protocols.ExecutorOptions{
		TemplateID:  "t",
		Options:     &types.Options{},
		InputHelper: input.NewHelper(),
	}

	return newRunner(options, logFailures, false, requests)
}

// The callback a block hands its events to records the block's values under its
// id for the next block, one event at a time, and a block that emits nothing
// records nothing.
//
//nolint:paralleltest // the logger is process global
func TestBlockValuesRecordsAndHandsOver(t *testing.T) {
	_ = captureLogs(t)

	req := &fakeRequest{protocolType: templateTypes.HTTPProtocol}
	values := NewBlockValues()

	var seen []string

	callback := values.Callback(req, func(event *output.InternalWrappedEvent) {
		seen = append(seen, event.InternalEvent["host"].(string))
	})

	callback(nil)
	require.Empty(t, seen, "a nil event is not handed to the engine")
	require.Empty(t, values.Previous(), "a nil event records nothing")

	callback(&output.InternalWrappedEvent{InternalEvent: output.InternalEvent{"host": "first"}})
	require.Equal(t, []string{"first"}, seen)
	require.Equal(t, "first", values.Previous()["block_host"])
}

// A block whose protocol has nothing to send for the target is reported as
// ErrNoInput and is not a failure: it is not logged, and it does not warn.
//
//nolint:paralleltest // the logger is process global
func TestRunnerReportsBlockWithoutInput(t *testing.T) {
	logged := captureLogs(t)

	req := &fakeRequest{protocolType: templateTypes.FileProtocol}
	runner := newTestRunner(t, true, req)

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com:8443/path"))
	err := runner.Run(ctx, req, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})

	require.ErrorIs(t, err, ErrNoInput)
	require.Zero(t, req.calls, "a block without input does not run")
	require.NotContains(t, logged.String(), "Could not execute request")
	require.NoError(t, ctx.GenerateErrorMessage(), "a block without input is not a scan error")
}

// A failed request is logged on the scan and warns, and the next block still
// gets the values of the blocks that ran.
//
//nolint:paralleltest // the logger is process global
func TestRunnerLogsFailedRequest(t *testing.T) {
	logged := captureLogs(t)

	errRefused := errors.New("connection refused")

	req := &fakeRequest{protocolType: templateTypes.HTTPProtocol, err: errRefused}
	runner := newTestRunner(t, true, req)

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com"))
	err := runner.Run(ctx, req, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})

	require.ErrorIs(t, err, errRefused)
	require.Equal(t, 1, req.calls)
	require.ErrorIs(t, ctx.GenerateErrorMessage(), errRefused)
	require.Contains(t, logged.String(), "Could not execute request")
	require.Equal(t, "h", runner.Values().Previous()["block_host"])
}

// A cancelled scan is not a failed request: the engine reports the context
// error the caller returns, and a warning here would print it twice.
//
//nolint:paralleltest // the logger is process global
func TestRunnerDoesNotWarnOnCancellation(t *testing.T) {
	logged := captureLogs(t)

	goCtx, cancel := context.WithCancel(context.Background())
	cancel()

	req := &fakeRequest{protocolType: templateTypes.HTTPProtocol, err: context.Canceled}
	runner := newTestRunner(t, true, req)

	ctx := scan.NewScanContext(goCtx, contextargs.NewWithInput(goCtx, "https://example.com"))
	err := runner.Run(ctx, req, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})

	require.ErrorIs(t, err, context.Canceled)
	require.NotContains(t, logged.String(), "Could not execute request")
}

// A flow counts how often each request ran: a request the flow never ran counts
// as processed, and extra runs are added to the total.
//
//nolint:paralleltest // the logger is process global
func TestRunnerReconcilesProgress(t *testing.T) {
	_ = captureLogs(t)

	options := &protocols.ExecutorOptions{
		TemplateID:  "t",
		Options:     &types.Options{},
		InputHelper: input.NewHelper(),
		Progress:    &recordingProgress{},
	}
	neverRan := &fakeRequest{protocolType: templateTypes.HTTPProtocol}
	ranTwice := &fakeRequest{protocolType: templateTypes.HTTPProtocol}

	runner := newRunner(options, false, true, []protocols.Request{neverRan, ranTwice})
	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com"))

	// the runner counts every run, so the second block is run twice
	require.NoError(t, runner.Run(ctx, ranTwice, output.InternalEvent{}, func(*output.InternalWrappedEvent) {}))
	require.NoError(t, runner.Run(ctx, ranTwice, output.InternalEvent{}, func(*output.InternalWrappedEvent) {}))

	runner.ReconcileProgress()

	progress := options.Progress.(*recordingProgress)
	require.Equal(t, int64(1), progress.skipped, "the block that never ran counts as processed")
	require.Equal(t, int64(1), progress.addedToTotal, "the extra run of the other block is added to the total")
}

// recordingProgress records what a flow settles in the scan progress.
type recordingProgress struct {
	skipped      int64
	addedToTotal int64
}

func (p *recordingProgress) Stop()                           {}
func (p *recordingProgress) Init(int64, int, int64)          {}
func (p *recordingProgress) IncrementRequests()              {}
func (p *recordingProgress) IncrementMatched()               {}
func (p *recordingProgress) IncrementErrorsBy(int64)         {}
func (p *recordingProgress) IncrementFailedRequestsBy(int64) {}
func (p *recordingProgress) SetRequests(count uint64)        { p.skipped += int64(count) }
func (p *recordingProgress) AddToTotal(delta int64)          { p.addedToTotal += delta }

// clampedRequest reports a request count clamped at math.MaxInt.
type clampedRequest struct {
	fakeRequest
}

func (r *clampedRequest) Requests() int { return math.MaxInt }

// The extra runs of a request whose count was clamped at math.MaxInt saturate
// the total instead of wrapping it negative.
//
//nolint:paralleltest // the logger is process global
func TestRunnerReconcileSaturatesAClampedRequest(t *testing.T) {
	_ = captureLogs(t)

	options := &protocols.ExecutorOptions{
		TemplateID:  "t",
		Options:     &types.Options{},
		InputHelper: input.NewHelper(),
		Progress:    &recordingProgress{},
	}
	ranThrice := &clampedRequest{fakeRequest: fakeRequest{protocolType: templateTypes.HTTPProtocol}}

	runner := newRunner(options, false, true, []protocols.Request{ranThrice})
	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com"))
	for range 3 {
		require.NoError(t, runner.Run(ctx, ranThrice, output.InternalEvent{}, func(*output.InternalWrappedEvent) {}))
	}

	runner.ReconcileProgress()

	// The extra runs are counted from the request's own count, which is clamped
	// to MaxInt: on a 32-bit build two of those fit in an int64 and the sum is
	// not saturated.
	want := int64(math.MaxInt)
	if want <= math.MaxInt64/2 {
		want *= 2
	}
	require.Equal(t, want, options.Progress.(*recordingProgress).addedToTotal)
}
