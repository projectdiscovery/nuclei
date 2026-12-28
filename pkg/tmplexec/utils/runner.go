package utils

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"errors"
	"sync/atomic"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	nucleiutils "github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// ErrNoInput says that a block has nothing to send to this target: its
// protocol's input transform came back empty, as a file block's does for a URL
// target. The block is skipped; it is not a failure of the scan.
var ErrNoInput = errors.New("the protocol cannot take this input")

// Runner runs one request block of a template for one target, the same way in
// every template engine: it derives the block's input, serializes the result
// callback, counts the run and applies one policy to a failure. Where an engine
// passes values from block to block, it also hands the block the values of the
// blocks before it and records what the block produced for the blocks after it;
// a flow keeps its values in the template context instead. An engine keeps only
// its own callback, its stop check and, for flow, how it reports errors.
type Runner struct {
	options *protocols.ExecutorOptions
	values  *BlockValues

	// logFailures logs a failed request on the scan and warns about it, which
	// is what the generic and multiprotocol engines do. The flow engine
	// collects its request errors and reports them once for the whole flow, so
	// it leaves this off and keeps the error Run returns.
	logFailures bool

	// executions counts how many times the flow ran each request. Progress
	// assumed each request runs once, so the counts settle it (see
	// ReconcileProgress); the other engines run every request once and do not
	// need them.
	executions map[protocols.Request]*atomic.Int64

	// shareValues says whether a block is handed the values the blocks before
	// it produced. The generic and multiprotocol engines pass them on; a flow
	// keeps its values in the template context, which the flow script reads and
	// writes, and a flow block is not given the previous block's event.
	shareValues bool
}

// NewRunner returns a runner that logs a failed request on the scan and warns
// about it, as the generic and multiprotocol engines do. It does not count
// runs: those engines run every request once.
func NewRunner(options *protocols.ExecutorOptions, requests []protocols.Request) *Runner {
	return newRunner(options, true, false, requests)
}

// NewCountingRunner returns a runner for a flow, which collects its request
// errors and reports them once for the whole flow, and whose progress has to be
// settled at the end: it counts how many times each request ran, which
// ReconcileProgress needs.
//
// The counts are keyed by the request, so the requests have to be comparable
// values; the ones a parsed template produces are pointers.
func NewCountingRunner(options *protocols.ExecutorOptions, requests []protocols.Request) *Runner {
	runner := newRunner(options, false, true, requests)
	// a flow block is not handed the values of the blocks before it: the flow
	// script owns the template context, and a block renders from that
	runner.shareValues = false
	return runner
}

func newRunner(options *protocols.ExecutorOptions, logFailures, count bool, requests []protocols.Request) *Runner {
	runner := &Runner{
		options:     options,
		values:      NewBlockValues(),
		logFailures: logFailures,
		shareValues: true,
	}
	if count {
		runner.executions = make(map[protocols.Request]*atomic.Int64, len(requests))
		for _, req := range requests {
			runner.executions[req] = &atomic.Int64{}
		}
	}

	return runner
}

// InputForRequest returns the input a request of the given protocol sends to:
// the scan input, cloned so the transform of one block cannot change it for the
// next one, and transformed for that protocol. It returns ErrNoInput when the
// protocol cannot take this input at all.
func InputForRequest(input *contextargs.Context, options *protocols.ExecutorOptions, req protocols.Request) (*contextargs.Context, error) {
	inputItem := input.Clone()
	if options.InputHelper == nil || input.MetaInput.Input == "" || HasOfflineHTTPResponse(input.MetaInput, req.Type()) {
		return inputItem, nil
	}
	if inputItem.MetaInput.Input = options.InputHelper.TransformPinned(inputItem.MetaInput.Input, inputItem.MetaInput.CustomIP, req.Type()); inputItem.MetaInput.Input == "" {
		gologger.Debug().Msgf("[%s] %s block has no input to send for %s\n",
			options.TemplateID, req.Type(), input.MetaInput.PrettyPrint())

		return nil, ErrNoInput
	}

	return inputItem, nil
}

// Run executes one block with the values in payload and hands every event it
// produces to onEvent. It returns ErrNoInput when the block has nothing to send
// for this target, and the request's own error otherwise, already logged when
// the runner logs failures. A caller keeps going with the next block in both
// cases, as it does for a target the scan skipped (#5995).
func (r *Runner) Run(
	ctx *scan.ScanContext,
	req protocols.Request,
	payload output.InternalEvent,
	onEvent func(*output.InternalWrappedEvent),
) error {
	inputItem, err := InputForRequest(ctx.Input, r.options, req)
	if err != nil {
		return err
	}

	previous, callback := output.InternalEvent{}, onEvent
	if r.shareValues {
		previous, callback = r.values.Previous(), r.values.Callback(req, onEvent)
	}

	err = req.ExecuteWithResults(inputItem, payload, previous, callback)

	if r.executions != nil {
		if counter, ok := r.executions[req]; ok {
			counter.Add(1)
		}
	}
	interactshDisabled := r.options.Options != nil && r.options.Options.NoInteractsh
	// A block that could not run for want of an interaction URL never leaves, so
	// the scan records it here: generic, multiproto and every flow loop run their
	// blocks through Run, and a caller cannot forget it. A request without an
	// interaction URL is what the user asked for with -ni, not an unreachable
	// OAST server, so it is not recorded then.
	if err != nil && ctx.Context().Err() == nil && !interactshDisabled {
		NoteInteractshUnavailable(r.options.TemplateID, err)
	}
	// A cancelled scan is not a failed request: the engine reports the context
	// error the caller returns, and a warning here would print it twice.
	if err != nil && r.logFailures && ctx.Context().Err() == nil {
		logRequestError(ctx, r.options.TemplateID, err)
	}

	return err
}

// Values returns the values the blocks that already ran produced, which the
// runner hands to the next block.
func (r *Runner) Values() *BlockValues {
	return r.values
}

// ReconcileProgress settles progress for a flow, whose total assumed each
// request runs once: requests the flow never ran count as processed, as
// protocols do for skipped requests, and extra runs of a request are added to
// the total.
func (r *Runner) ReconcileProgress() {
	if r.options.Progress == nil {
		return
	}

	for req, executions := range r.executions {
		switch runs := executions.Load(); {
		case runs == 0:
			r.options.Progress.SetRequests(uint64(req.Requests()))
		case runs > 1:
			r.options.Progress.AddToTotal(nucleiutils.SaturatingMulInt64(runs-1, int64(req.Requests())))
		}
	}
}
