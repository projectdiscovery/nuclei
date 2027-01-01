package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hoststop"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestDASTExecutorAppliesHostStopRules(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(rulesPath, []byte(`
- name: blocked
  matchers:
    - type: status
      status: [403]
`), 0o600))
	options := types.DefaultOptions()
	options.HostStopMatchersFile = rulesPath

	cache, err := newHostErrorsCache(&NucleiExecutorOptions{Options: options, Logger: options.Logger})
	require.NoError(t, err)
	stopCache, ok := cache.(*hoststop.Cache)
	require.True(t, ok, "the rules wrap the host errors cache")

	blocked := contextargs.NewWithInput(context.Background(), "https://blocked.example")
	stopCache.Stop(blocked, "blocked")
	require.True(t, stopCache.Check("http", blocked), "a stopped host is skipped")

	options.HostStopMatchersFile = filepath.Join(t.TempDir(), "missing.yaml")
	_, err = newHostErrorsCache(&NucleiExecutorOptions{Options: options, Logger: options.Logger})
	require.Error(t, err, "a rules file that cannot be read stops the server from starting")
}

func TestDASTExecutorWithoutHostStopRules(t *testing.T) {
	options := types.DefaultOptions()
	cache, err := newHostErrorsCache(&NucleiExecutorOptions{Options: options, Logger: options.Logger})
	require.NoError(t, err)
	require.IsType(t, &hosterrorscache.Cache{}, cache)

	options.NoHostErrors = true
	options.HostStopMatchersFile = ""
	cache, err = newHostErrorsCache(&NucleiExecutorOptions{Options: options, Logger: options.Logger})
	require.NoError(t, err)
	require.Nil(t, cache)
}
