package format

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown/util"
	"github.com/stretchr/testify/require"
)

func TestCreateReportDescriptionTruncatesOnRuneBoundary(t *testing.T) {
	// 5119 ASCII bytes, then a two byte rune straddling the 5120 byte cut
	event := &output.ResultEvent{
		TemplateID: "t", Host: "h", Type: "http", Timestamp: time.Now(),
		Response: strings.Repeat("a", 5119) + "é" + "ZZZ",
	}
	result := CreateReportDescription(event, &util.MarkdownFormatter{}, false)
	require.True(t, utf8.ValidString(result), "the report must stay valid UTF-8")
	require.Contains(t, result, "Truncated")
	require.NotContains(t, result, "ZZZ")
}

func TestCreateReportDescriptionKeepsMultilineExtractedResultsInTheList(t *testing.T) {
	event := &output.ResultEvent{
		TemplateID: "t", Host: "h", Type: "http", Timestamp: time.Now(),
		ExtractedResults: []string{"first\nsecond\r\nthird", "other"},
	}
	result := CreateReportDescription(event, &util.MarkdownFormatter{}, true)
	require.Contains(t, result, "- first\n  second\n  third\n- other\n")
}

func TestCreateReportDescriptionListsMetadataInKeyOrder(t *testing.T) {
	meta := map[string]interface{}{}
	for _, k := range []string{"m", "c", "x", "a", "q", "e", "z", "b", "k", "d"} {
		meta[k] = k
	}
	event := &output.ResultEvent{TemplateID: "t", Host: "h", Type: "http", Timestamp: time.Now(), Metadata: meta}
	first := CreateReportDescription(event, &util.MarkdownFormatter{}, true)
	for i := 0; i < 20; i++ {
		require.Equal(t, first, CreateReportDescription(event, &util.MarkdownFormatter{}, true))
	}
	a, b, z := strings.Index(first, "- a: a"), strings.Index(first, "- b: b"), strings.Index(first, "- z: z")
	require.True(t, a >= 0 && a < b && b < z, "metadata is listed by key: %q", first)
}

func TestCreateTemplateInfoTableMetadata(t *testing.T) {
	info := model.Info{
		Name:           "n",
		SeverityHolder: severity.Holder{Severity: severity.Low},
		Metadata: map[string]interface{}{
			"zeta":     "last",
			"max-req":  42,
			"shodan":   []interface{}{"a", "b"},
			"verified": true,
			"empty":    "  ",
			"nothing":  nil,
			"alpha":    "first",
		},
	}
	result := CreateTemplateInfoTable(&info, &util.MarkdownFormatter{})
	require.Contains(t, result, "| max-req | 42 |")
	require.Contains(t, result, "| verified | true |")
	require.Contains(t, result, "| shodan |")
	require.NotContains(t, result, "| empty |")
	require.NotContains(t, result, "| nothing |")
	keys := []string{"| alpha |", "| max-req |", "| shodan |", "| verified |", "| zeta |"}
	last := -1
	for _, k := range keys {
		idx := strings.Index(result, k)
		require.Greater(t, idx, last, "rows are ordered by key: %s in %q", k, result)
		last = idx
	}
}

func TestCreateTemplateInfoTableEscapesListMetadata(t *testing.T) {
	table := CreateTemplateInfoTable(&model.Info{
		Name:     "n",
		Metadata: map[string]interface{}{"refs": []interface{}{"a|b", "x\ny"}},
	}, &util.MarkdownFormatter{})
	require.Contains(t, table, `a\|b`)
	require.NotContains(t, table, "x\ny")
	for _, line := range strings.Split(strings.TrimSpace(table), "\n") {
		require.Equal(t, 3, strings.Count(strings.ReplaceAll(line, `\|`, ""), "|"), line)
	}
}
