package runner

import (
	"math"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	templatetypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestEstimateSecondsTakesTheSlowestBound(t *testing.T) {
	r := &Runner{options: &types.Options{
		RateLimit: 150, RateLimitDuration: time.Second,
		TemplateThreads: 25, BulkSize: 25,
		HeadlessTemplateThreads: 10, HeadlessBulkSize: 10,
	}}

	require.Equal(t, 20, r.estimateSeconds(3000, 3000, 0, 12), "rate limit bound")
	require.Equal(t, 10, r.estimateSeconds(52, 41, 660, 660), "one long entry runs its requests in sequence")
	require.Equal(t, 9, r.estimateSeconds(100, 0, 60000, 60), "headless cost spreads over the headless pool")

	r.options.RateLimit = 0
	require.Equal(t, 0, r.estimateSeconds(3000, 3000, 0, 1), "no rate limit, cost spread over 625 slots")
}

// A template whose request count was clamped at math.MaxInt keeps the plan's
// totals at the largest int instead of wrapping them negative, which would read
// as a plan with no work left.
func TestPlanSummarySaturatesAClampedEntry(t *testing.T) {
	var summary planSummary
	var headlessCost, nonHeadlessCost, longest int
	addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Requests: math.MaxInt, Cost: math.MaxInt})
	addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Requests: 3, Cost: 3})

	require.Equal(t, 2, summary.Entries)
	require.Equal(t, math.MaxInt, summary.Requests, "the requests total clamps instead of wrapping")
	require.Equal(t, math.MaxInt, summary.Cost, "the cost total clamps instead of wrapping")
	require.Equal(t, math.MaxInt, longest, "the longest entry is still the clamped one")
	require.Zero(t, headlessCost, "an http entry is not part of the headless cost")

	addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Requests: math.MaxInt, Cost: math.MaxInt, Protocol: templatetypes.HeadlessProtocol.String()})
	addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Requests: 2, Cost: 2, Protocol: templatetypes.HeadlessProtocol.String()})
	require.Equal(t, math.MaxInt, headlessCost, "the headless cost clamps too")
}

// An ordinary plan is unaffected: the totals are what plain addition gives.
func TestPlanSummaryKeepsOrdinaryTotals(t *testing.T) {
	var summary planSummary
	var headlessCost, nonHeadlessCost, longest int
	addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Requests: 7, Cost: 5})
	addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Requests: 4, Cost: 9, Protocol: templatetypes.HeadlessProtocol.String()})

	require.Equal(t, 11, summary.Requests)
	require.Equal(t, 14, summary.Cost)
	require.Equal(t, 9, headlessCost)
	require.Equal(t, 9, longest)
}

// A clamped request total at a low rate limit is a duration past the int
// range; the estimate saturates instead of converting to a negative int.
func TestEstimateSecondsSaturatesAClampedTotal(t *testing.T) {
	r := &Runner{options: &types.Options{RateLimit: 1, RateLimitDuration: time.Second}}
	require.Equal(t, math.MaxInt, r.estimateSeconds(math.MaxInt, 0, 0, 0))
	r.options.RateLimitDuration = time.Minute
	require.Equal(t, math.MaxInt, r.estimateSeconds(math.MaxInt, 0, 0, 0))
}

// A saturated total must not make the headless pool look like it ate the
// non-headless cost: the two are accumulated apart.
func TestAddPlanEntryKeepsThePoolsApartWhenSaturated(t *testing.T) {
	var summary planSummary
	var headlessCost, nonHeadlessCost, longest int

	for i := 0; i < 2; i++ {
		addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Cost: math.MaxInt, Requests: 1})
		addPlanEntry(&summary, &headlessCost, &nonHeadlessCost, &longest, core.PlanEntry{Cost: math.MaxInt, Requests: 1, Protocol: templatetypes.HeadlessProtocol.String()})
	}

	require.Equal(t, math.MaxInt, summary.Cost, "the total clamps")
	require.Equal(t, math.MaxInt, headlessCost, "the headless pool clamps")
	require.Equal(t, math.MaxInt, nonHeadlessCost, "the non-headless cost is not the clamped total minus the headless one")
}
