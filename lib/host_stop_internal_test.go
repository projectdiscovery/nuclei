package nuclei

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hoststop"
	pkgtypes "github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func writeStopRules(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
- name: `+name+`
  matchers:
    - type: status
      status: [403]
`), 0o600))
	return path
}

// baseWithStopRules is a base engine with a host errors cache that skips a
// host after one error and the host stop rules of file.
func baseWithStopRules(t *testing.T, file string) *NucleiEngine {
	t.Helper()
	opts := pkgtypes.DefaultOptions()
	opts.HostStopMatchersFile = file
	rules, err := hoststop.Load(file)
	require.NoError(t, err)
	hostErrCache := hosterrorscache.New(1, hosterrorscache.DefaultMaxHostsCount, nil)
	return &NucleiEngine{opts: opts, hostErrCache: hostErrCache, hostStopCache: hoststop.New(hostErrCache, rules)}
}

func failHost(cache hosterrorscache.CacheInterface, ctx *contextargs.Context) {
	for range 3 {
		cache.MarkFailedOrRemove("http", ctx, errors.New("i/o timeout"))
	}
}

// An execution that turns host errors off keeps the engine's host stops but
// does not skip a host for its errors.
func TestEphemeralHostErrorsHonoursPerCallNoHostErrors(t *testing.T) {
	base := baseWithStopRules(t, writeStopRules(t, "engine-rule"))
	stopped := contextargs.NewWithInput(context.Background(), "https://stopped.example")
	base.hostStopCache.Stop(stopped, "engine-rule")
	failing := contextargs.NewWithInput(context.Background(), "https://failing.example")
	failHost(base.hostErrCache, failing)
	require.True(t, base.hostStopCache.Check("http", failing))

	opts := base.opts.Copy()
	opts.NoHostErrors = true
	cache, err := ephemeralHostErrors(base, opts)
	require.NoError(t, err)

	require.True(t, cache.Check("http", stopped), "the engine's stops still apply")
	require.False(t, cache.Check("http", failing), "host errors are off for this execution")
}

// An execution with its own rules file uses those rules.
func TestEphemeralHostErrorsUsesPerCallRules(t *testing.T) {
	base := baseWithStopRules(t, writeStopRules(t, "engine-rule"))
	opts := base.opts.Copy()
	opts.HostStopMatchersFile = writeStopRules(t, "call-rule")

	cache, err := ephemeralHostErrors(base, opts)
	require.NoError(t, err)
	stopCache, ok := cache.(*hoststop.Cache)
	require.True(t, ok)
	require.Equal(t, "call-rule", stopCache.Match(map[string]interface{}{"status_code": 403}, matchStatus))

	// an engine without rules loads an execution's rules too
	base.hostStopCache = nil
	base.opts.HostStopMatchersFile = ""
	cache, err = ephemeralHostErrors(base, opts)
	require.NoError(t, err)
	require.IsType(t, &hoststop.Cache{}, cache)
}

// Without rules an execution gets the plain host errors cache, or none.
func TestEphemeralHostErrorsWithoutRules(t *testing.T) {
	base := baseWithStopRules(t, writeStopRules(t, "engine-rule"))
	opts := base.opts.Copy()
	opts.HostStopMatchersFile = ""
	cache, err := ephemeralHostErrors(base, opts)
	require.NoError(t, err)
	require.Same(t, base.hostErrCache, cache)

	opts.NoHostErrors = true
	cache, err = ephemeralHostErrors(base, opts)
	require.NoError(t, err)
	require.Nil(t, cache)
}

func matchStatus(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	return matcher.Result(matcher.MatchStatusCode(data["status_code"].(int))), nil
}
