package generators

import (
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// The protocol layer builds this payload per request, so two requests in one
// scan reach it at the same time, and with -environment-variables the first of
// them fills the package's environment map. Reading and writing that map from
// several goroutines at once is a data race, which this test runs under -race.
func TestBuildPayloadFromOptionsReadsTheEnvironmentConcurrently(t *testing.T) {
	// Start from an unread environment, so the first call in this test is the
	// one that fills it. The reset makes the test repeatable under -count.
	envVars = nil
	envVarsOnce = sync.Once{}
	t.Cleanup(func() {
		envVars = nil
		envVarsOnce = sync.Once{}
	})
	t.Setenv("NUCLEI_ENV_RACE_TEST", "value")

	const requests = 8
	// One engine's options per request: the payload cache is keyed by the
	// options pointer, so distinct engines compute it independently, which is
	// the case the cache's comment says it supports.
	options := make([]*types.Options, requests)
	for i := range options {
		options[i] = &types.Options{EnvironmentVariables: true}
		t.Cleanup(func() { ClearOptionsPayloadMap(options[i]) })
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]map[string]interface{}, requests)
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = BuildPayloadFromOptions(options[i])
		}(i)
	}
	close(start)
	wg.Wait()

	for _, payload := range results {
		require.Equal(t, "value", payload["NUCLEI_ENV_RACE_TEST"], "every request sees the environment")
	}
}
