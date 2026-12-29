package writer

import (
	stderrors "errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"go.uber.org/multierr"
)

// WriteFailure is an error that says a record could not be persisted. It is not
// a failure of the template: the template ran, matched, and the result existed,
// and only the sink refused it. A caller that decides whether to run a template
// again for another target must not read it as one, or a full disk makes the
// same template run once per URL on the host.
type WriteFailure struct{ Err error }

func (e *WriteFailure) Error() string { return e.Err.Error() }

func (e *WriteFailure) Unwrap() error { return e.Err }

// maxErrorWalkDepth bounds the walk below, so an error that unwraps to itself
// cannot spin forever.
const maxErrorWalkDepth = 32

// OnlyWriteFailures reports whether err says a record was lost and nothing else,
// so a caller can tell a refused record from a failed execution. Every branch of
// a joined error has to say the same thing, and a wrapper is walked through: a
// context wrapper around errors.Join(timeout, writeFailure) still carries the
// timeout, so it is a failure of the execution, not a write-only error.
func OnlyWriteFailures(err error) bool {
	return onlyWriteFailures(err, 0)
}

func onlyWriteFailures(err error, depth int) bool {
	if err == nil || depth > maxErrorWalkDepth {
		return false
	}
	if _, ok := err.(*WriteFailure); ok {
		return true
	}
	switch typed := err.(type) {
	case interface{ Unwrap() []error }:
		branches := typed.Unwrap()
		if len(branches) == 0 {
			return false
		}
		for _, one := range branches {
			if !onlyWriteFailures(one, depth+1) {
				return false
			}
		}

		return true
	case interface{ Unwrap() error }:
		return onlyWriteFailures(typed.Unwrap(), depth+1)
	}

	return false
}

// WriteResult is a helper for writing results to the output.
//
// The bool reports whether the event held a result, which is what it always
// meant; it does not say whether the record reached its sinks. The error is the
// first failure to persist one. A record a required sink refused is not a
// warning between results: the caller is the only place that knows which
// template and which target lost it, so the failure is returned as well as
// logged. The callers that cannot act on it still get the log line.
func WriteResult(data *output.InternalWrappedEvent, out output.Writer, progress progress.Progress, issuesClient reporting.Client) (bool, error) {
	// Handle the case where no result found for the template.
	// In this case, we just show misc information about the failed
	// match for the template.
	if !data.HasOperatorResult() {
		return false, nil
	}
	var matched bool
	var writeErr error
	for _, result := range data.Results {
		var suppressed bool
		if err := out.Write(result); err != nil {
			// A suppression alone is expected. Other errors, even when they
			// come with a suppression from a multi writer, are real failures.
			var writeErrs []error
			for _, e := range multierr.Errors(err) {
				if stderrors.Is(e, output.ErrHoneypotSuppressed) {
					suppressed = true
				} else {
					writeErrs = append(writeErrs, e)
				}
			}
			if len(writeErrs) > 0 {
				failure := multierr.Combine(writeErrs...)
				gologger.Warning().Msgf("Could not write output event: %s\n", failure)
				writeErr = multierr.Append(writeErr, failure)
			}
		}

		// Only create issues when the result was not suppressed.
		if issuesClient != nil && !suppressed {
			if err := issuesClient.CreateIssue(result); err != nil {
				gologger.Warning().Msgf("Could not create issue on tracker: %s", err)
			}
		}
		if !matched {
			matched = true
		}
		if !suppressed {
			progress.IncrementMatched()
		}
	}
	return matched, writeErr
}
