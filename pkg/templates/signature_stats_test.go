package templates_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// TestRecordSignatureRuntimeVerifier parses a template verified by a signer
// registered at runtime and counts it the way pkg/catalog/loader and
// pkg/templates/workflows do. The runtime signer's identifier has no
// preallocated counter in SignatureStats, so the old direct map indexing
// (SignatureStats[verifier].Add(1)) panicked on a nil *atomic.Uint64.
func TestRecordSignatureRuntimeVerifier(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "record-signature-runtime-verifier"
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	s := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, s)

	eo := testutils.NewMockExecuterOptions(options, nil)
	eo.TemplatePath = "x.yaml"
	src := "id: x\n\ninfo:\n  name: x\n  author: a\n  severity: info\n\njavascript:\n  - code: |\n      Export(\"x\")\n"
	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(signTemplateForTest(t, s, src)), nil, eo)
	require.NoError(t, err)
	require.True(t, tmpl.Verified)
	require.NotEmpty(t, tmpl.TemplateVerifier)

	before := templates.SignatureStatsSnapshot()[tmpl.TemplateVerifier]
	templates.RecordSignature(tmpl.TemplateVerifier)
	require.Equal(t, before+1, templates.SignatureStatsSnapshot()[tmpl.TemplateVerifier])
}

// TestRecordSignatureConcurrent exercises lazy counter creation from many
// goroutines alongside snapshot reads; it exists to fail under -race if the
// map guarding regresses.
func TestRecordSignatureConcurrent(t *testing.T) {
	// the counters survive between runs of this test in one process, so
	// compare with the counts before it started
	initial := templates.SignatureStatsSnapshot()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			verifier := fmt.Sprintf("runtime-verifier-%d", i%4)
			for j := 0; j < 50; j++ {
				templates.RecordSignature(verifier)
				_ = templates.SignatureStatsSnapshot()
			}
		}(i)
	}
	wg.Wait()
	snapshot := templates.SignatureStatsSnapshot()
	for i := 0; i < 4; i++ {
		verifier := fmt.Sprintf("runtime-verifier-%d", i)
		require.Equal(t, initial[verifier]+100, snapshot[verifier])
	}
}
