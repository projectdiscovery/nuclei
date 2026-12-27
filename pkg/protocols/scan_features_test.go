package protocols

import (
	"context"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestAttachScanFeaturesDefaults(t *testing.T) {
	e := &ExecutorOptions{Options: &types.Options{}}
	e.AttachScanFeatures()
	if e.HTTPService == nil || e.HostLimit == nil || e.StreamLimit == nil {
		t.Fatalf("defaults must attach placement and adaptive concurrency: %+v", e)
	}
}

func TestAttachScanFeaturesHonoursDisable(t *testing.T) {
	e := &ExecutorOptions{Options: &types.Options{
		DisableServicePlacement:    true,
		DisableAdaptiveConcurrency: true,
	}}
	e.AttachScanFeatures()
	if e.HTTPService != nil || e.HostLimit != nil || e.StreamLimit != nil {
		t.Fatal("disabled features must stay off")
	}
}

// A long-lived engine keeps the instances (templates may hold a copy of the
// options) and only empties their per-scan content.
func TestResetScanStateRestoresAdaptiveLimits(t *testing.T) {
	e := &ExecutorOptions{Options: &types.Options{}}
	e.AttachScanFeatures()
	service, hostLimit, streamLimit := e.HTTPService, e.HostLimit, e.StreamLimit
	const endpoint = "example.com:443"
	limits := []struct {
		name    string
		limiter *hostlimit.Limiter
		initial int
	}{
		{"host", hostLimit, hostLimit.Limit(endpoint)},
		{"stream", streamLimit, streamLimit.Limit(endpoint)},
	}
	for _, limit := range limits {
		ticket, err := limit.limiter.Acquire(context.Background(), endpoint)
		if err != nil {
			t.Fatalf("acquire %s limit ticket: %v", limit.name, err)
		}
		ticket.Release(hostlimit.Outcome{Overload: true})
		if got := limit.limiter.Limit(endpoint); got >= limit.initial {
			t.Fatalf("%s limit after overload = %d, want below %d", limit.name, got, limit.initial)
		}
	}
	e.ResetScanState()
	if e.HTTPService != service || e.HostLimit != hostLimit || e.StreamLimit != streamLimit {
		t.Fatal("reset must keep the same instances")
	}
	for _, limit := range limits {
		if got := limit.limiter.Limit(endpoint); got != limit.initial {
			t.Errorf("%s limit after reset = %d, want %d", limit.name, got, limit.initial)
		}
	}
}

func TestScanFeatureHelpersOnNil(t *testing.T) {
	var e *ExecutorOptions
	e.AttachScanFeatures()
	e.ResetScanState()
	(&ExecutorOptions{}).AttachScanFeatures()
	(&ExecutorOptions{}).ResetScanState()
}
