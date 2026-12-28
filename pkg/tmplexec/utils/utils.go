package utils

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"errors"
	"strings"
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

// interactshUnavailableReported guards the one default-verbosity line: a scan
// makes many such requests and the user needs to read the cause once.
var interactshUnavailableReported atomic.Bool

// countInteractshUnavailable counts a request that could not get an interaction
// URL: it never left, so its template ran less than it was asked to. Without
// the count a scan with an unreachable OAST server reads as "no results found".
// The first one is also printed at the default verbosity, because the per-request
// warning is hidden there.
func countInteractshUnavailable(err error) {
	if !errors.Is(err, commoninteractsh.ErrInteractshClientNotInitialized) {
		return
	}
	stats.Increment(interactshUnavailableStats)
	if !interactshUnavailableReported.Swap(true) {
		gologger.Print().Msgf("[%v] Could not get an interaction URL, so templates that need one cannot run: %s", "WRN", err)
	}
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
	ctx.LogError(err)

	if errors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
		return
	}

	countInteractshUnavailable(err)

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
