package nuclei

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	pkgtypes "github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestWithConfigFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nuclei.yaml")
	cfg := `tags:
  - cve
severity:
  - high
  - critical
exclude-tags:
  - dos
header:
  - "X-Test: 1"
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfg), 0o600))

	ne, err := NewNucleiEngine(WithConfigFile(cfgPath))
	require.NoError(t, err)
	defer ne.Close()

	opts := ne.Options()
	require.Contains(t, opts.Tags, "cve")
	require.Contains(t, opts.ExcludeTags, "dos")
	require.Contains(t, opts.CustomHeaders, "X-Test: 1")

	got := map[severity.Severity]bool{}
	for _, s := range opts.Severities {
		got[s] = true
	}
	require.True(t, got[severity.High])
	require.True(t, got[severity.Critical])
}

func TestWithConfigBytes(t *testing.T) {
	cfg := []byte("tags:\n  - cve\ntemplate-id:\n  - CVE-2024-0001\n")

	ne, err := NewNucleiEngine(WithConfigBytes(cfg))
	require.NoError(t, err)
	defer ne.Close()

	opts := ne.Options()
	require.Contains(t, opts.Tags, "cve")
	require.Contains(t, opts.IncludeIds, "CVE-2024-0001")
}

func TestWithConfigBytes_ScalarKnobs(t *testing.T) {
	cfg := []byte("rate-limit: 99\nbulk-size: 7\nconcurrency: 42\ntimeout: 30\nretries: 5\n")

	ne, err := NewNucleiEngine(WithConfigBytes(cfg))
	require.NoError(t, err)
	defer ne.Close()

	opts := ne.Options()
	require.Equal(t, 99, opts.RateLimit)
	require.Equal(t, 7, opts.BulkSize)
	require.Equal(t, 42, opts.TemplateThreads)
	require.Equal(t, 30, opts.Timeout)
	require.Equal(t, 5, opts.Retries)
}

func TestWithReportingConfigFile(t *testing.T) {
	dir := t.TempDir()
	rcPath := filepath.Join(dir, "report.yaml")
	rc := `github:
  username: test-user
  owner: test-owner
  token: test-token
  project-name: test-project
  issue-label: test
`
	require.NoError(t, os.WriteFile(rcPath, []byte(rc), 0o600))

	ne, err := NewNucleiEngine(WithReportingConfigFile(rcPath))
	require.NoError(t, err)
	defer ne.Close()

	ropts := ne.reportingOptionsForTest()
	require.NotNil(t, ropts)
	require.NotNil(t, ropts.GitHub)
	require.Equal(t, "test-user", ropts.GitHub.Username)
	require.Equal(t, "test-owner", ropts.GitHub.Owner)
}

func TestWithReportingConfigBytes(t *testing.T) {
	rc := []byte(`github:
  username: test-user
  owner: test-owner
  token: test-token
  project-name: test-project
`)
	ne, err := NewNucleiEngine(WithReportingConfigBytes(rc))
	require.NoError(t, err)
	defer ne.Close()

	ropts := ne.reportingOptionsForTest()
	require.NotNil(t, ropts)
	require.NotNil(t, ropts.GitHub)
	require.Equal(t, "test-user", ropts.GitHub.Username)
}

// Invalid YAML must return an error, not a silently empty config.
func TestWithReportingConfigBytes_InvalidYAML(t *testing.T) {
	rc := []byte("this: is: not: valid: yaml: ::::\n")
	_, err := NewNucleiEngine(WithReportingConfigBytes(rc))
	require.Error(t, err)
}

func TestWithExecutionOrder(t *testing.T) {
	for _, order := range []string{"", pkgtypes.ExecutionOrderTiered, pkgtypes.ExecutionOrderPath} {
		ne := &NucleiEngine{opts: pkgtypes.DefaultOptions()}
		require.NoError(t, WithExecutionOrder(order)(ne), order)
		require.Equal(t, order, ne.opts.ExecutionOrder)
	}

	ne := &NucleiEngine{opts: pkgtypes.DefaultOptions()}
	require.Error(t, WithExecutionOrder("tierd")(ne), "a misspelled order is rejected")
	require.Empty(t, ne.opts.ExecutionOrder)
}

func TestWithHostRateLimitOption(t *testing.T) {
	ctx := context.Background()
	opts := pkgtypes.DefaultOptions()

	ne := &NucleiEngine{opts: opts}
	t.Cleanup(func() {
		if ne.rateLimiter != nil {
			ne.rateLimiter.Stop()
		}
	})
	require.NoError(t, WithHostRateLimit(ctx, 7, 2*time.Second)(ne))
	require.True(t, opts.PerHostRateLimit)
	require.Equal(t, 7, opts.RateLimit)
	require.Equal(t, 2*time.Second, opts.RateLimitDuration)
	// No limiter is installed here: init builds it from the final options.
	require.Nil(t, ne.rateLimiter)

	// A global option after the host option leaves the per-host budget alone.
	require.NoError(t, WithGlobalRateLimitCtx(ctx, 50, time.Second)(ne))
	require.True(t, opts.PerHostRateLimit)
	require.Equal(t, 7, opts.RateLimit)
	require.Equal(t, 2*time.Second, opts.RateLimitDuration)
	require.Nil(t, ne.rateLimiter)

	// The host option after a global option replaces the global limiter.
	opts = pkgtypes.DefaultOptions()
	ne = &NucleiEngine{opts: opts}
	t.Cleanup(func() {
		if ne.rateLimiter != nil {
			ne.rateLimiter.Stop()
		}
	})
	require.NoError(t, WithGlobalRateLimitCtx(ctx, 50, time.Second)(ne))
	require.Equal(t, uint(50), ne.rateLimiter.GetLimit())
	require.NoError(t, WithHostRateLimit(ctx, 3, time.Second)(ne))
	require.True(t, opts.PerHostRateLimit)
	require.Equal(t, 3, opts.RateLimit)
	require.Nil(t, ne.rateLimiter)

	// Negative values fail before changing the options.
	opts = pkgtypes.DefaultOptions()
	ne = &NucleiEngine{opts: opts}
	require.Error(t, WithHostRateLimit(ctx, -1, time.Second)(ne))
	require.Error(t, WithHostRateLimit(ctx, 1, -time.Second)(ne))
	require.False(t, opts.PerHostRateLimit)
	require.Nil(t, ne.rateLimiter)
}

func TestWithHostRateLimitOverridesRateLimitMinute(t *testing.T) {
	opts := pkgtypes.DefaultOptions()
	opts.RateLimitMinute = 600
	ne := &NucleiEngine{opts: opts}
	require.NoError(t, WithHostRateLimit(context.Background(), 7, 2*time.Second)(ne))
	// init only replaces the budget when RateLimitMinute is set.
	require.Zero(t, ne.opts.RateLimitMinute)
	require.Equal(t, 7, ne.opts.RateLimit)
	require.Equal(t, 2*time.Second, ne.opts.RateLimitDuration)
}

func TestGlobalRateLimitAfterWithOptionsPerHost(t *testing.T) {
	ctx := context.Background()
	opts := pkgtypes.DefaultOptions().Copy()
	opts.PerHostRateLimit = true
	ne := &NucleiEngine{opts: pkgtypes.DefaultOptions()}
	require.NoError(t, WithHostRateLimit(ctx, 7, 2*time.Second)(ne))
	// WithOptions replaces the options, so the host budget no longer owns them
	require.NoError(t, WithOptions(opts)(ne))
	require.NoError(t, WithGlobalRateLimitCtx(ctx, 5, time.Second)(ne))
	require.Equal(t, 5, ne.opts.RateLimit)
	require.Equal(t, time.Second, ne.opts.RateLimitDuration)
	// the global limiter stays unlimited in per-host mode: init builds it
	require.Nil(t, ne.rateLimiter)
}

func TestWithHostRateLimitZeroDurationStaysUnlimited(t *testing.T) {
	ne := &NucleiEngine{opts: pkgtypes.DefaultOptions()}
	require.NoError(t, WithHostRateLimit(context.Background(), 5, 0)(ne))
	// no budget is stored, so the one second default cannot turn it into a limit
	require.True(t, ne.opts.PerHostRateLimit)
	require.Zero(t, ne.opts.RateLimit)
	require.Zero(t, ne.opts.RateLimitDuration)
}

func TestCreateEphemeralObjectsDefaultsPerHostDuration(t *testing.T) {
	opts := pkgtypes.DefaultOptions().Copy()
	opts.PerHostRateLimit = true
	opts.RateLimit = 5
	opts.RateLimitDuration = 0

	base := &NucleiEngine{executerOpts: &protocols.ExecutorOptions{}}
	u, err := createEphemeralObjects(context.Background(), base, opts, nil)
	require.NoError(t, err)
	t.Cleanup(u.executerOpts.RateLimiter.Stop)
	require.Equal(t, time.Second, opts.RateLimitDuration)
}

func TestCreateEphemeralObjectsUsesUnlimitedGlobalWhenPerHost(t *testing.T) {
	opts := pkgtypes.DefaultOptions().Copy()
	opts.PerHostRateLimit = true
	opts.RateLimit = 5
	opts.RateLimitDuration = 2 * time.Second

	base := &NucleiEngine{executerOpts: &protocols.ExecutorOptions{}}
	u, err := createEphemeralObjects(context.Background(), base, opts, nil)
	require.NoError(t, err)
	require.NotNil(t, u.executerOpts.RateLimiter)
	t.Cleanup(u.executerOpts.RateLimiter.Stop)
	require.Equal(t, uint(math.MaxUint32), u.executerOpts.RateLimiter.GetLimit())
}
