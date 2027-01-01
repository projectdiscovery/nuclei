package scan

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/utils/errkit"
)

type ScanContextOption func(*ScanContext)

func WithEvents() ScanContextOption {
	return func(sc *ScanContext) {
		sc.withEvents = true
	}
}

type ScanContext struct {
	ctx context.Context

	// exported / configurable fields
	Input *contextargs.Context

	// callbacks or hooks
	OnError   func(error)
	OnResult  func(e *output.InternalWrappedEvent)
	OnWarning func(string)

	// unexported state fields
	error      error
	errorCount uint64
	warnings   []string
	events     []*output.InternalWrappedEvent
	results    []*output.ResultEvent

	// what to log
	withEvents bool

	// might not be required but better to sync
	m sync.Mutex

	// eventWrites serializes the writes of the cumulative error and warning
	// messages into the recorded events. The message is computed under m and
	// written after m is released, so without this a call that computed an
	// older message could write it after a newer one and leave the event
	// reporting less than the context knows.
	eventWrites sync.Mutex

	// The hooks are called outside m, so a hook that logs on this context cannot
	// wait for a lock its own goroutine holds. m used to serialize the hooks
	// themselves, though, and the callbacks in the tree rely on it: two requests
	// of one template can log at the same time, and the workflow callback writes
	// its firstMatched flag and lazy.go its extracts map without a lock of their
	// own. One mutex per kind keeps each kind serialized the way m did, while
	// leaving a hook free to log on its own context: that takes a different
	// mutex from the one its goroutine is holding.
	resultCallbacks  sync.Mutex
	errorCallbacks   sync.Mutex
	warningCallbacks sync.Mutex
}

// NewScanContext creates a new scan context using input
func NewScanContext(ctx context.Context, input *contextargs.Context) *ScanContext {
	return &ScanContext{ctx: ctx, Input: input}
}

// Context returns the context of the scan
func (s *ScanContext) Context() context.Context {
	return s.ctx
}

func (s *ScanContext) GenerateErrorMessage() error {
	s.m.Lock()
	defer s.m.Unlock()

	return s.error
}

// ErrorCount returns the total number of errors recorded via LogError on this
// scan context. Unlike GenerateErrorMessage, which truncates once errkit
// reaches MaxErrorDepth, ErrorCount monotonically increments on every error.
func (s *ScanContext) ErrorCount() uint64 {
	s.m.Lock()
	defer s.m.Unlock()

	return s.errorCount
}

// GenerateResult returns final results slice from all events. The results are
// copies: the context keeps writing the scan error into the results it holds,
// so a caller that has been handed the slice never sees it change underneath.
func (s *ScanContext) GenerateResult() []*output.ResultEvent {
	s.m.Lock()
	defer s.m.Unlock()

	results := make([]*output.ResultEvent, 0, len(s.results))
	for _, result := range s.results {
		if result == nil {
			results = append(results, nil)
			continue
		}
		clone := *result
		results = append(results, &clone)
	}
	return results
}

// LogEvent logs events to all events and triggers any callbacks
func (s *ScanContext) LogEvent(e *output.InternalWrappedEvent) {
	if e == nil {
		// do not log nil events
		return
	}

	e.RLock()
	results := e.Results
	e.RUnlock()

	s.m.Lock()
	if s.withEvents {
		s.events = append(s.events, e)
	}
	s.results = append(s.results, results...)
	onResult := s.OnResult
	s.m.Unlock()

	// The callback runs after the lock is released, so a callback that logs a
	// warning or an error on this context cannot wait for a lock its own
	// goroutine is holding. Callbacks of one kind still run one at a time, as
	// they did under m: the ones in the tree share state between calls.
	if onResult != nil {
		// the unlock is deferred so a hook that panics cannot leave the mutex
		// held: the caller may recover the panic and log again
		s.resultCallbacks.Lock()
		defer s.resultCallbacks.Unlock()
		onResult(e)
	}
}

// LogError logs error to all events and triggers any callbacks
func (s *ScanContext) LogError(err error) {
	if err == nil {
		return
	}

	s.eventWrites.Lock()
	s.m.Lock()
	if s.error == nil {
		s.error = err
	} else {
		s.error = errkit.Append(s.error, err)
	}
	s.errorCount++
	errorMessage := s.error.Error()
	// The results recorded so far carry the error of the scan. Each one is
	// replaced by a copy rather than written in place: LogEvent hands the same
	// pointers to the hook, so a hook that reads a result while an error is
	// logged would be reading it while it is written. Copying here costs one
	// shallow copy per recorded result per error, not one per logged event.
	for i, result := range s.results {
		if result != nil {
			updated := *result
			updated.Error = errorMessage
			s.results[i] = &updated
		}
	}
	events := slices.Clone(s.events)
	onError := s.OnError
	s.m.Unlock()

	for _, e := range events {
		if e.InternalEvent == nil {
			continue
		}
		// the event belongs to the protocol that produced it, so it is written
		// under the event's own lock
		e.Lock()
		e.InternalEvent["error"] = errorMessage
		e.Unlock()
	}
	s.eventWrites.Unlock()

	// the callback runs outside eventWrites as well as outside s.m, so a hook
	// that logs on this context cannot wait for a lock its own goroutine holds
	if onError != nil {
		// deferred for the same reason as the result hook: a panic in the hook
		// must not keep every later callback of this kind waiting
		s.errorCallbacks.Lock()
		defer s.errorCallbacks.Unlock()
		onError(err)
	}
}

// LogWarning logs warning to all events
func (s *ScanContext) LogWarning(format string, args ...any) {
	val := fmt.Sprintf(format, args...)

	s.eventWrites.Lock()
	s.m.Lock()
	s.warnings = append(s.warnings, val)
	message := strings.Join(s.warnings, "; ")
	events := slices.Clone(s.events)
	onWarning := s.OnWarning
	s.m.Unlock()

	for _, e := range events {
		if e.InternalEvent == nil {
			continue
		}
		e.Lock()
		e.InternalEvent["warning"] = message
		e.Unlock()
	}
	s.eventWrites.Unlock()

	if onWarning != nil {
		// deferred for the same reason as the result hook: a panic in the hook
		// must not keep every later callback of this kind waiting
		s.warningCallbacks.Lock()
		defer s.warningCallbacks.Unlock()
		onWarning(val)
	}
}
