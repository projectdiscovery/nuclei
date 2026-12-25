package util

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMarkDownHeaderCreation(t *testing.T) {
	testCases := []struct {
		headers       []string
		expectedValue string
	}{
		{nil, ""},
		{[]string{}, ""},
		{[]string{"one"}, "| one |\n| --- |\n"},
		{[]string{"one", "two"}, "| one | two |\n| --- | --- |\n"},
		{[]string{"one", "two", "three"}, "| one | two | three |\n| --- | --- | --- |\n"},
	}

	for _, currentTestCase := range testCases {
		t.Run(strings.Join(currentTestCase.headers, ","), func(t1 *testing.T) {
			require.Equal(t1, CreateTableHeader(currentTestCase.headers...), currentTestCase.expectedValue)
		})
	}
}

func TestCreateTemplateInfoTableTooManyColumns(t *testing.T) {
	table, err := CreateTable([]string{"one", "two"}, [][]string{
		{"a", "b", "c"},
		{"d"},
		{"e", "f", "g"},
		{"h", "i"},
	})

	require.NotNil(t, err)
	require.Empty(t, table)
}

func TestCreateTemplateInfoTable1Column(t *testing.T) {
	table, err := CreateTable([]string{"one"}, [][]string{{"a"}, {"b"}, {"c"}})

	expected := `| one |
| --- |
| a |
| b |
| c |
`

	require.Nil(t, err)
	require.Equal(t, expected, table)
}

func TestCreateTemplateInfoTable2Columns(t *testing.T) {
	table, err := CreateTable([]string{"one", "two"}, [][]string{
		{"a", "b"},
		{"c"},
		{"d", "e"},
	})

	expected := `| one | two |
| --- | --- |
| a | b |
| c |  |
| d | e |
`

	require.Nil(t, err)
	require.Equal(t, expected, table)
}

func TestCreateTemplateInfoTable3Columns(t *testing.T) {
	table, err := CreateTable([]string{"one", "two", "three"}, [][]string{
		{"a", "b", "c"},
		{"d"},
		{"e", "f", "g"},
		{"h", "i"},
	})

	expected := `| one | two | three |
| --- | --- | --- |
| a | b | c |
| d |  |  |
| e | f | g |
| h | i |  |
`

	require.Nil(t, err)
	require.Equal(t, expected, table)
}

func TestCreateCodeBlockKeepsContent(t *testing.T) {
	testCases := []struct {
		name    string
		content string
		fence   string
	}{
		{"plain text", "GET / HTTP/1.1", "```"},
		{"empty", "", "```"},
		{"backslashes", `curl -d '{"a":"line\nnext"}' 'C:\dir'`, "```"},
		{"backticks", "echo `id`", "```"},
		{"code block", "before\n```\n# heading\n```\nafter", "````"},
		{"longer run", "```\n`````\n````", "``````"},
		{"run at the end", "text ```", "````"},
		{"longest run that is kept", strings.Repeat("`", 254) + "\n# heading", strings.Repeat("`", 255)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			block := MarkdownFormatter{}.CreateCodeBlock("Response", tc.content, "http")
			require.Equal(t, "\n**Response**\n"+tc.fence+"http\n"+tc.content+"\n"+tc.fence+"\n", block)
		})
	}
}

// A fence of more than 255 backticks is closed by a line of 255 in cmark-gfm, so
// no run in the content may be that long.
func TestCreateCodeBlockSplitsLongBacktickRuns(t *testing.T) {
	run := func(length int) string { return strings.Repeat("`", length) }
	testCases := []struct {
		name     string
		content  string
		expected string
	}{
		{"one too many", run(255) + "\n# heading", run(254) + " `\n# heading"},
		{"two full runs", run(508) + "\n# heading", run(254) + " " + run(254) + "\n# heading"},
		{"three runs", run(509), run(254) + " " + run(254) + " `"},
		{
			"only the run that is too long",
			"a  b\n" + run(254) + "\n" + run(255) + "\n" + run(3) + " c",
			"a  b\n" + run(254) + "\n" + run(254) + " `\n" + run(3) + " c",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			block := MarkdownFormatter{}.CreateCodeBlock("Response", tc.content, "http")
			require.Equal(t, "\n**Response**\n"+run(255)+"http\n"+tc.expected+"\n"+run(255)+"\n", block)
		})
	}
}
