package sarif

import (
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/stretchr/testify/require"
)

// Once a rule is registered, later results for the same template reference it
// and do not replace the descriptor with fields from their own event.
func TestExportRegisteredRuleReusesFirstDescriptor(t *testing.T) {
	exporter, err := New(&Options{File: filepath.Join(t.TempDir(), "report.sarif")})
	require.NoError(t, err)

	first := makeEvent()
	require.NoError(t, exporter.Export(first))
	registered := exporter.rules[0]

	second := makeEvent()
	second.Info.Name = "Another finding name"
	second.Info.Description = "Another filled description"
	second.Info.Tags = stringslice.StringSlice{Value: []string{"other"}}
	second.Info.Classification = &model.Classification{
		CWEID:     stringslice.StringSlice{Value: []string{"CWE-22"}},
		CVSSScore: 1.2,
	}
	second.TemplateURL = "https://templates.example.com/other.yaml"
	require.NoError(t, exporter.Export(second))

	require.Len(t, exporter.rules, 1)
	require.Equal(t, registered, exporter.rules[0])
	require.Equal(t, 0, exporter.rulemap[first.TemplateID])
}

// The rule descriptor carries the template's tags, description and help text,
// so it is built once, when the template's first result is exported. Later
// results of the same template reuse the registered descriptor; rebuilding it
// cost about 65 allocations and 3.6KB of garbage per result before this was
// fixed. The bound sits between the two measured counts.
//
// The race detector instruments every memory access and allocates for its own
// bookkeeping, which moves both numbers far above the bound, so this assertion
// only runs in a build without it. TestExportRegisteredRuleReusesFirstDescriptor
// guards the same contract there and does not depend on allocation counts.
func TestExportRegisteredRuleDoesNotRebuildDescriptor(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("allocation counts are not comparable under the race detector")
	}

	exporter, err := New(&Options{File: filepath.Join(t.TempDir(), "report.sarif")})
	require.NoError(t, err)
	event := makeEvent()
	require.NoError(t, exporter.Export(event))

	allocs := testing.AllocsPerRun(20, func() {
		if err := exporter.Export(event); err != nil {
			t.Fatal(err)
		}
	})
	require.Less(t, allocs, 170.0)
	require.Len(t, exporter.rules, 1)
}
