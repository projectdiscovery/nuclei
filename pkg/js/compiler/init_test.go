package compiler

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// Init must size the pool from a local copy and never write the default back
// to the caller's options.
func TestInitDoesNotMutateOptions(t *testing.T) {
	old := PoolingJsVmConcurrency
	t.Cleanup(func() { PoolingJsVmConcurrency = old })

	opts := &types.Options{JsConcurrency: 0}
	require.NoError(t, Init(opts))
	require.Zero(t, opts.JsConcurrency)
	require.Equal(t, 100-NonPoolingVMConcurrency, PoolingJsVmConcurrency)

	opts = &types.Options{JsConcurrency: 150}
	require.NoError(t, Init(opts))
	require.Equal(t, 150, opts.JsConcurrency)
	require.Equal(t, 150-NonPoolingVMConcurrency, PoolingJsVmConcurrency)
}
