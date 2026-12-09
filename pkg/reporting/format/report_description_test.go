package format

import (
	"math"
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

func TestCreateTemplateInfoTableMetadataListsAndMaps(t *testing.T) {
	table := CreateTemplateInfoTable(&model.Info{
		Name: "n",
		Metadata: map[string]interface{}{
			"refs":   []interface{}{"https://a.example", "https://b.example", nil, "  "},
			"ports":  []interface{}{80, 443},
			"nested": []interface{}{[]interface{}{"x", "y"}, "z"},
			"tags":   []string{"one", "two"},
			"extra":  map[string]interface{}{"b": 2, "a": "q|r"},
			"legacy": map[interface{}]interface{}{"k": []interface{}{1, 2}},
		},
	}, &util.MarkdownFormatter{})
	require.Contains(t, table, "| refs | https://a.example, https://b.example |")
	require.Contains(t, table, "| ports | 80, 443 |")
	require.Contains(t, table, "| nested | x, y, z |")
	require.Contains(t, table, "| tags | one, two |")
	require.Contains(t, table, `| extra | {"a":"q\|r","b":2} |`)
	require.Contains(t, table, `| legacy | {"k":[1,2]} |`)
	require.NotContains(t, table, "[https")
	require.NotContains(t, table, "map[")
}

func TestCreateTemplateInfoTableMetadataKeyCollisionKeepsEveryEntry(t *testing.T) {
	meta := map[string]interface{}{
		"legacy": map[interface{}]interface{}{1: "int", "1": "string", 1.0: "float", "z": "other"},
	}
	var first string
	for i := 0; i < 20; i++ {
		table := CreateTemplateInfoTable(&model.Info{Name: "n", Metadata: meta}, &util.MarkdownFormatter{})
		if i == 0 {
			first = table
		}
		require.Equal(t, first, table, "output is deterministic")
	}
	for _, v := range []string{"int", "string", "float", "other"} {
		require.Contains(t, first, v, "no entry is lost")
	}
	// keys that do not collide keep the plain object form
	plain := CreateTemplateInfoTable(&model.Info{Name: "n", Metadata: map[string]interface{}{
		"legacy": map[interface{}]interface{}{1: "a", "b": "c"},
	}}, &util.MarkdownFormatter{})
	require.Contains(t, plain, `{"1":"a","b":"c"}`)
}

func TestMetadataMapCollisionFallbackIsLinear(t *testing.T) {
	// every level collides (1 and "1"), so a fallback that re-walks its children
	// doubles the work per level
	var nested interface{} = "leaf"
	for i := 0; i < 26; i++ {
		nested = map[interface{}]interface{}{1: nested, "1": "x"}
	}
	done := make(chan string, 1)
	go func() {
		done <- CreateTemplateInfoTable(&model.Info{Name: "n", Metadata: map[string]interface{}{"deep": nested}}, &util.MarkdownFormatter{})
	}()
	select {
	case table := <-done:
		require.Contains(t, table, "| deep |")
		require.Contains(t, table, "leaf")
	case <-time.After(5 * time.Second):
		t.Fatal("collision fallback is not linear in the size of the metadata")
	}
}

func TestMetadataMapUnsupportedFloatsKeepTheRow(t *testing.T) {
	table := CreateTemplateInfoTable(&model.Info{Name: "n", Metadata: map[string]interface{}{
		"inf":   map[interface{}]interface{}{math.Inf(1): "a", "+Inf": "b"},
		"value": map[string]interface{}{"x": math.NaN(), "y": math.Inf(-1)},
	}}, &util.MarkdownFormatter{})
	require.Contains(t, table, "| inf |")
	require.Contains(t, table, "a")
	require.Contains(t, table, "b")
	require.Contains(t, table, `{"x":"NaN","y":"-Inf"}`)
}

func TestCreateReportDescriptionOmitRawDropsTheCurlCommand(t *testing.T) {
	event := &output.ResultEvent{
		TemplateID: "t", Host: "h", Type: "http", Timestamp: time.Now(),
		Request:     "GET / HTTP/1.1\r\nAuthorization: Bearer SECRET",
		CURLCommand: "curl -H 'Authorization: Bearer SECRET' http://h/",
	}
	require.Contains(t, CreateReportDescription(event, &util.MarkdownFormatter{}, false), "CURL command")
	omitted := CreateReportDescription(event, &util.MarkdownFormatter{}, true)
	require.NotContains(t, omitted, "SECRET")
	require.NotContains(t, omitted, "CURL command")
}
