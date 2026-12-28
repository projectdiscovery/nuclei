package index_test

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// The metadata index decides, before a template is parsed, whether the scan
// filters keep it (pkg/catalog/loader reads it through index.Filter.Matches).
// The parse-time TagFilter makes the same decision again for templates the
// index let through. An optimisation in front of a decision must not change it:
// a template the TagFilter keeps has to survive the index too, or the same
// -severity / -type flag runs a different set of templates depending on which
// path sees the template first.

// TestSeverityFilterAgreesOnUndefinedSeverity covers a template that declares
// no severity, or a value that does not map to one. The parse-time filter lets
// it pass a severity filter and lets it past a severity exclusion; the index
// has to agree on both.
func TestSeverityFilterAgreesOnUndefinedSeverity(t *testing.T) {
	critical := severity.Critical

	metadata := &index.Metadata{
		ID:       "undefined-severity",
		FilePath: "/tmp/undefined-severity.yaml",
		Severity: severity.Undefined.String(),
	}
	template := &templates.Template{
		ID: "undefined-severity",
		Info: model.Info{
			Name:           "undefined severity",
			SeverityHolder: severity.Holder{Severity: severity.Undefined},
		},
	}

	for _, tc := range []struct {
		name  string
		index *index.Filter
		tag   *templates.TagFilter
	}{
		{
			name:  "included by -severity",
			index: &index.Filter{Severities: []severity.Severity{critical}},
			tag: newTagFilter(t, &templates.TagFilterConfig{
				Severities: severity.Severities{critical},
			}),
		},
		{
			name:  "not excluded by -exclude-severity",
			index: &index.Filter{ExcludeSeverities: []severity.Severity{critical}},
			tag: newTagFilter(t, &templates.TagFilterConfig{
				ExcludeSeverities: severity.Severities{critical},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			indexKeeps := tc.index.Matches(metadata)
			tagKeeps, _ := tc.tag.Match(template, nil)
			// Both filters must keep the template, not merely agree: a change
			// that made both drop it would pass an equality-only check while
			// rejecting the template these cases say is kept.
			if !indexKeeps || !tagKeeps {
				t.Fatalf("both filters must keep the template: metadata index keeps it = %v, parse-time filter keeps it = %v", indexKeeps, tagKeeps)
			}
		})
	}
}

// TestProtocolTypeFilterAgreesOnInvalidType covers a template whose protocol
// type does not map, which the parse-time filter lets past both a type filter
// and a type exclusion.
func TestProtocolTypeFilterAgreesOnInvalidType(t *testing.T) {
	metadata := &index.Metadata{
		ID:           "invalid-type",
		FilePath:     "/tmp/invalid-type.yaml",
		ProtocolType: types.InvalidProtocol.String(),
	}
	// A template with no requests of any protocol has no protocol type.
	template := &templates.Template{
		ID:   "invalid-type",
		Info: model.Info{Name: "invalid type"},
	}

	for _, tc := range []struct {
		name  string
		index *index.Filter
		tag   *templates.TagFilter
	}{
		{
			name:  "included by -type",
			index: &index.Filter{ProtocolTypes: []types.ProtocolType{types.HTTPProtocol}},
			tag: newTagFilter(t, &templates.TagFilterConfig{
				Protocols: types.ProtocolTypes{types.HTTPProtocol},
			}),
		},
		{
			name:  "not excluded by -exclude-type",
			index: &index.Filter{ExcludeProtocolTypes: []types.ProtocolType{types.HTTPProtocol}},
			tag: newTagFilter(t, &templates.TagFilterConfig{
				ExcludeProtocols: types.ProtocolTypes{types.HTTPProtocol},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			indexKeeps := tc.index.Matches(metadata)
			tagKeeps, _ := tc.tag.Match(template, nil)
			// Both filters must keep the template, not merely agree: a change
			// that made both drop it would pass an equality-only check while
			// rejecting the template these cases say is kept.
			if !indexKeeps || !tagKeeps {
				t.Fatalf("both filters must keep the template: metadata index keeps it = %v, parse-time filter keeps it = %v", indexKeeps, tagKeeps)
			}
		})
	}
}

// newTagFilter builds the parse-time filter from a config, failing the test
// when the config is rejected.
func newTagFilter(t *testing.T, c *templates.TagFilterConfig) *templates.TagFilter {
	t.Helper()
	filter, err := templates.NewTagFilter(c)
	if err != nil {
		t.Fatalf("could not build the parse-time filter: %v", err)
	}
	return filter
}
