package format

import (
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown/util"
	"github.com/stretchr/testify/require"
)

// The metadata of the finding goes into the same report as the template info
// table, and reaches GitHub, Jira and Linear issue bodies through this
// function. A list or a map has to read the same way in both places instead of
// showing the Go value.
func TestCreateReportDescriptionRendersListAndMapMetadata(t *testing.T) {
	event := &output.ResultEvent{
		TemplateID: "t", Host: "h", Type: "http", Timestamp: time.Now(),
		Metadata: map[string]interface{}{
			"tags":   []string{"one", "two"},
			"ports":  []interface{}{80, 443},
			"nested": map[string]interface{}{"b": 2, "a": "q"},
			"legacy": map[interface{}]interface{}{"k": []interface{}{1, 2}},
			"count":  3,
		},
	}

	description := CreateReportDescription(event, &util.MarkdownFormatter{}, true)
	require.Contains(t, description, "- tags: one, two")
	require.Contains(t, description, "- ports: 80, 443")
	require.Contains(t, description, `- nested: {"a":"q","b":2}`)
	require.Contains(t, description, `- legacy: {"k":[1,2]}`)
	require.Contains(t, description, "- count: 3")
	require.NotContains(t, description, "[one two]")
	require.NotContains(t, description, "map[")
}
