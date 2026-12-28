package utils

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	commoninteractsh "github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// interactshUnavailableStats counts requests that could not run because the scan
// had no interactsh client. The key matches templates.InteractshUnavailableStats,
// which carries the description shown in the summary; templates cannot be
// imported here, it reaches this package through tmplexec and would cycle.
const interactshUnavailableStats = "interactsh-unavailable-requests"

// interactshUnavailableTemplates holds the templates whose requests could not
// get an interaction URL. A template counts once, however many of its requests
// could not run: one failed block can stand for several paths, so a request
// count would undercount.
var interactshUnavailableTemplates sync.Map

// interactshUnavailableCause holds the fullest error seen for the scan. The
// first failure can carry less than a later one, and the scan reports the cause
// once at its end, so the longest message is the one worth keeping. Comparing
// and replacing it is one step: two failures that both read an empty cause would
// otherwise let the shorter message overwrite the longer one.
var (
	interactshUnavailableCause   atomic.Value
	interactshUnavailableCauseMu sync.Mutex
)

// NoteInteractshUnavailable records that a request of templateID could not run
// because the scan has no interactsh client. It never left, so the template ran
// less than it was asked to, and without this a scan against an unreachable OAST
// server reads as "no results found".
func NoteInteractshUnavailable(templateID string, err error) {
	if !errors.Is(err, commoninteractsh.ErrInteractshClientNotInitialized) {
		return
	}
	if _, seen := interactshUnavailableTemplates.LoadOrStore(templateID, struct{}{}); !seen {
		stats.Increment(interactshUnavailableStats)
	}
	message := err.Error()
	interactshUnavailableCauseMu.Lock()
	defer interactshUnavailableCauseMu.Unlock()
	if current, _ := interactshUnavailableCause.Load().(string); len(message) > len(current) {
		interactshUnavailableCause.Store(message)
	}
}

// InteractshUnavailableCause returns the fullest error recorded since the scan
// started, or an empty string when no request failed for want of a client. The
// scan prints it once, where it reports its own result: a per-request line is
// hidden at the default verbosity, and printing per request would bury it.
func InteractshUnavailableCause() string {
	cause, _ := interactshUnavailableCause.Load().(string)
	return cause
}

// ResetInteractshUnavailable clears the report for a new scan. The count lives in
// the process-wide stats store, so a later scan in the same process must not
// inherit the previous one's failures.
func ResetInteractshUnavailable() {
	interactshUnavailableTemplates.Clear()
	interactshUnavailableCauseMu.Lock()
	defer interactshUnavailableCauseMu.Unlock()
	interactshUnavailableCause.Store("")
	stats.Reset(interactshUnavailableStats)
}

// FillPreviousEvent is a helper function to get the previous event from the event
// without leading to duplicate prefixes
func FillPreviousEvent(reqID string, event *output.InternalWrappedEvent, previous *mapsutil.SyncLockMap[string, any]) {
	if reqID == "" {
		return
	}

	for k, v := range event.InternalEvent {
		if _, ok := previous.Get(k); ok {
			continue
		}

		if strings.HasPrefix(k, reqID+"_") {
			continue
		}

		var builder strings.Builder

		builder.WriteString(reqID)
		builder.WriteString("_")
		builder.WriteString(k)

		_ = previous.Set(builder.String(), v)
	}
}

// HasOfflineHTTPResponse reports whether this input already carries a response
// body for offline/passive HTTP matching (e.g. burp/jsonl/yaml exports).
// When true, InputHelper filepath transforms must be skipped so URL-shaped
// MetaInput.Input values are not discarded.
func HasOfflineHTTPResponse(meta *contextargs.MetaInput, proto templateTypes.ProtocolType) bool {
	if meta == nil || proto != templateTypes.OfflineHTTPProtocol {
		return false
	}
	rr := meta.ReqResp
	return rr != nil && rr.Response != nil && strings.TrimSpace(rr.Response.Raw) != ""
}

// LogRequestError logs the error of a request on the scan and warns about it.
// The executers return nil for it, so the engine has no error to warn about.
// A skip for an unresponsive address gets no warning, like the engine's own
// skip of a target.
func LogRequestError(ctx *scan.ScanContext, templateID string, err error) {
	logRequestError(ctx, templateID, err, false)
}

// logRequestError is LogRequestError for a scan whose user may have turned
// interactsh off (-ni): a request without an interaction URL is then what they
// asked for, not an unreachable OAST server, so it is not reported as one.
func logRequestError(ctx *scan.ScanContext, templateID string, err error, interactshDisabled bool) {
	ctx.LogError(err)

	if errors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
		return
	}

	if !interactshDisabled {
		NoteInteractshUnavailable(templateID, err)
	}

	gologger.Warning().Msgf("[%s] Could not execute request for %s: %s\n",
		templateID, ctx.Input.MetaInput.PrettyPrint(), err)
}

// IsOutputMatch reports whether the event is a match that is printed as a
// result. A match produced only by internal matchers is a precondition for
// later requests and is not a result.
func IsOutputMatch(event *output.InternalWrappedEvent) bool {
	if event == nil || !event.HasOperatorResult() || !event.OperatorsResult.Matched {
		return false
	}
	if event.OperatorsResult.Operators == nil {
		return true
	}
	for _, m := range event.OperatorsResult.Operators.Matchers {
		if !m.Internal {
			return true
		}
	}
	return false
}
