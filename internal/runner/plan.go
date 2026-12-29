package runner

import (
	"math"
	"slices"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// httpRequestSeconds is the time of one http request the plan costs are
// weighted against (see core.PlanEntry.Cost).
const httpRequestSeconds = 0.015

// planSummary is the last line of a plan file, written once every entry is
// known.
type planSummary struct {
	Entries int `json:"entries"`
	// Alternatives are entries that run only when another of their origin
	// fails, so they are left out of every other total.
	Alternatives int `json:"alternatives,omitempty"`
	Requests     int `json:"requests"`
	Cost         int `json:"cost"`
	// EstimatedSeconds is the largest of the time the rate limit allows, the
	// cost spread over every concurrent slot, and the longest entry, whose
	// requests run one after another. Hosts slower than the measured request
	// time make the scan take longer.
	EstimatedSeconds int `json:"estimated-seconds"`
}

// writePlan writes one JSON line per unit of work the scan would run,
// followed by the summary. Targets are listed as given: inputs that the scan
// would probe to an http url first are not probed here, since probing sends
// requests.
func (r *Runner) writePlan(store *loader.Store, engine *core.Engine) error {
	if !r.options.DisableHTTPProbe && loader.IsHTTPBasedProtocolUsed(store) && r.isInputNonHTTP() {
		r.Logger.Info().Msgf("Targets without a scheme are planned as given; the scan probes them for http(s) first")
	}
	// The plan is written through the sink: the entries stream into a temp file
	// and Commit makes them visible, so a scan killed while writing its plan
	// leaves the previous one in place, and the plan is private to its user.
	writer, err := sink.Open(sink.Options{Path: r.options.PlanFile, Mode: sink.Replace})
	if err != nil {
		return err
	}
	// An entry or a summary that fails to encode returns without a Commit, so the
	// sink is released on every path: Release closes the descriptor and removes
	// the temporary file, and it is a no-op after a Commit.
	defer func() { _ = writer.Release() }()

	var summary planSummary
	var headlessCost, longest int
	var encodeErr error
	var nonHeadlessCost int
	engine.Plan(slices.Concat(store.Templates(), store.Workflows()), r.inputProvider, r.options.DisableClustering, func(entry core.PlanEntry) {
		if encodeErr != nil {
			return
		}
		var data []byte
		if data, encodeErr = json.Marshal(entry); encodeErr == nil {
			encodeErr = writer.WriteLine(data)
		}
		if entry.AlternativeTo != "" {
			summary.Alternatives++
			return
		}
		addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, entry)
	})
	if encodeErr != nil {
		return encodeErr
	}
	summary.EstimatedSeconds = r.estimateSeconds(summary.Requests, nonHeadlessCost, headlessCost, longest)
	summaryLine, err := json.Marshal(map[string]planSummary{"summary": summary})
	if err != nil {
		return err
	}
	if err := writer.WriteLine(summaryLine); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	r.Logger.Info().Msgf("Plan written to %s: %d template runs, up to %d requests, about %ds", r.options.PlanFile, summary.Entries, summary.Requests, summary.EstimatedSeconds)
	return nil
}

// addPlanEntry folds one planned entry into the run's totals. The counts
// saturate: an entry whose requests were clamped at math.MaxInt must not make
// the plan total wrap negative, which reads as a plan with no work left.
func addPlanEntry(summary *planSummary, headlessCost, nonHeadlessCost, longest *int, entry core.PlanEntry) {
	summary.Entries++
	summary.Requests = utils.SaturatingAddInt(summary.Requests, entry.Requests)
	summary.Cost = utils.SaturatingAddInt(summary.Cost, entry.Cost)
	*longest = max(*longest, entry.Cost)
	// The two pools are accumulated apart rather than one subtracted from the
	// total: a saturated total would make the subtraction report a cost the
	// headless pool never had.
	if entry.Protocol == types.HeadlessProtocol.String() {
		*headlessCost = utils.SaturatingAddInt(*headlessCost, entry.Cost)
		return
	}
	*nonHeadlessCost = utils.SaturatingAddInt(*nonHeadlessCost, entry.Cost)
}

// estimateSeconds estimates the scan duration. Headless templates run in
// their own, smaller pool, so their cost is spread over it separately.
func (r *Runner) estimateSeconds(requests, cost, headlessCost, longest int) int {
	seconds := float64(longest) * httpRequestSeconds
	if r.options.RateLimit > 0 && r.options.RateLimitDuration > 0 {
		seconds = max(seconds, float64(requests)/(float64(r.options.RateLimit)/r.options.RateLimitDuration.Seconds()))
	}
	if slots := r.options.TemplateThreads * r.options.BulkSize; slots > 0 {
		seconds = max(seconds, float64(cost)*httpRequestSeconds/float64(slots))
	}
	if slots := r.options.HeadlessTemplateThreads * r.options.HeadlessBulkSize; slots > 0 {
		seconds = max(seconds, float64(headlessCost)*httpRequestSeconds/float64(slots))
	}
	if seconds+0.5 >= float64(math.MaxInt) {
		return math.MaxInt
	}
	return int(seconds + 0.5)
}
