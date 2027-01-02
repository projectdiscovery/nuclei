package templates_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// requireTrailingDataError matches the strict JSON decoder's rejection of a
// payload that holds more than one document.
func requireTrailingDataError(t *testing.T, err error) {
	t.Helper()
	require.ErrorContains(t, err, "trailing data")
}

// A template supplied as bytes has no extension to take its format from, so the
// format is detected from the content. JSON input must go through the JSON
// decoder, which rejects the second document of a concatenated payload; the
// YAML decoder silently keeps the first one.
func TestParseTemplateFromReaderRejectsTrailingJSONData(t *testing.T) {
	setup()

	const source = `{
  "id": "reader-json-trailing",
  "info": {"name": "reader json trailing", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"], "matchers": [{"type": "word", "words": ["HTTP"]}]}]
}
{"id": "hijack", "info": {"name": "x", "author": "y", "severity": "high"}}
`

	opts := executerOpts.Copy()
	opts.Parser = templates.NewParser()
	_, err := templates.ParseTemplateFromReader(strings.NewReader(source), nil, opts)
	requireTrailingDataError(t, err)
}

// A single JSON document sent as bytes still parses, including one that starts
// with a byte order mark, which the format decision tolerates and the JSON
// decoder does not accept on its own.
func TestParseTemplateFromReaderDecodesJSONWithByteOrderMark(t *testing.T) {
	setup()

	const source = "\xef\xbb\xbf" + `{
  "id": "reader-json-bom",
  "info": {"name": "reader json bom", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"], "matchers": [{"type": "word", "words": ["HTTP"]}]}]
}`

	opts := executerOpts.Copy()
	opts.Parser = templates.NewParser()
	parsed, err := templates.ParseTemplateFromReader(strings.NewReader(source), nil, opts)
	require.NoError(t, err)
	require.Equal(t, "reader-json-bom", parsed.ID)
	require.Len(t, parsed.RequestsHTTP, 1)
}

// The JSON route has no UnmarshalYAML to reject an ID the file path refuses, so
// an empty or malformed id has to fail before it reaches the template options.
func TestParseTemplateFromReaderRejectsInvalidID(t *testing.T) {
	setup()

	for _, tc := range []struct {
		name   string
		source string
		want   string
	}{
		{
			name: "missing",
			source: `{
  "info": {"name": "reader json no id", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"], "matchers": [{"type": "word", "words": ["HTTP"]}]}]
}`,
			want: "mandatory 'id' field is missing",
		},
		{
			name: "malformed",
			source: `{
  "id": "bad id!",
  "info": {"name": "reader json bad id", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"], "matchers": [{"type": "word", "words": ["HTTP"]}]}]
}`,
			want: "invalid field format for 'id'",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := executerOpts.Copy()
			opts.Parser = templates.NewParser()
			_, err := templates.ParseTemplateFromReader(strings.NewReader(tc.source), nil, opts)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// YAML flow mappings also open with '{', so detection must not claim them for
// the JSON decoder. The whole payload has to be one JSON object for that.
func TestParseTemplateFromReaderKeepsYAMLFlowMapping(t *testing.T) {
	setup()

	const source = `{id: reader-flow-yaml, info: {name: reader flow yaml, author: pdteam, severity: info}, http: [{method: GET, path: ["{{BaseURL}}"], matchers: [{type: word, words: [HTTP]}]}]}`

	opts := executerOpts.Copy()
	opts.Parser = templates.NewParser()
	parsed, err := templates.ParseTemplateFromReader(strings.NewReader(source), nil, opts)
	require.NoError(t, err, "flow-style YAML must still decode as YAML")
	require.Equal(t, "reader-flow-yaml", parsed.ID)
	require.Len(t, parsed.RequestsHTTP, 1)
}

// The file path knows the format from the extension, and that has to hold when
// the template holds a preprocessor: expansion happens before decoding, and the
// expanded JSON must still be decoded as JSON.
func TestParsePreprocessedJSONFileRejectsTrailingData(t *testing.T) {
	setup()

	const source = `{
  "id": "preprocessed-json-trailing",
  "info": {"name": "preprocessed json {{randstr}}", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"], "matchers": [{"type": "word", "words": ["HTTP"]}]}]
}
{"id": "hijack", "info": {"name": "x", "author": "y", "severity": "high"}}
`

	dir := t.TempDir()
	path := filepath.Join(dir, "preprocessed-json-trailing.json")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))

	opts := executerOpts.Copy()
	opts.Parser = templates.NewParser()
	_, err := templates.Parse(path, nil, opts)
	requireTrailingDataError(t, err)
}

// The YAML path is unchanged by the format decision, including when a
// preprocessor is expanded.
func TestParsePreprocessedYAMLFileStillParses(t *testing.T) {
	setup()

	const source = `id: preprocessed-yaml
info:
  name: preprocessed yaml {{randstr}}
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/{{randstr}}"
    matchers:
      - type: word
        words:
          - HTTP
`

	dir := t.TempDir()
	path := filepath.Join(dir, "preprocessed-yaml.yaml")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))

	opts := executerOpts.Copy()
	opts.Parser = templates.NewParser()
	parsed, err := templates.Parse(path, nil, opts)
	require.NoError(t, err)
	require.Equal(t, "preprocessed-yaml", parsed.ID)
	require.NotContains(t, parsed.RequestsHTTP[0].Path[0], "{{randstr}}")
}

// The reader path is as strict as the file path. A field the template model does
// not know is a typo the scan would ignore, and the lax decoder accepted it
// while the same JSON loaded as a .json file failed. One case per place a
// template can carry one.
func TestParseTemplateFromReaderRejectsUnknownFields(t *testing.T) {
	setup()

	tests := []struct {
		name   string
		source string
	}{
		{
			name:   "top level",
			source: `{"id":"unknown-top","idz":"x","info":{"name":"n","author":"a","severity":"info"},"http":[{"method":"GET","path":["{{BaseURL}}"]}]}`,
		},
		{
			name:   "under info",
			source: `{"id":"unknown-info","info":{"name":"n","author":"a","severity":"info","namez":"x"},"http":[{"method":"GET","path":["{{BaseURL}}"]}]}`,
		},
		{
			name:   "under a request",
			source: `{"id":"unknown-request","info":{"name":"n","author":"a","severity":"info"},"http":[{"method":"GET","path":["{{BaseURL}}"],"pathz":"/x"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := executerOpts.Copy()
			opts.Parser = templates.NewParser()
			_, err := templates.ParseTemplateFromReader(strings.NewReader(tt.source), nil, opts)
			require.Error(t, err, "an unknown field has to be rejected on the reader path too")
			require.Contains(t, err.Error(), "unknown field")
		})
	}
}

func TestParseTemplateFromReaderLaxAcceptsTrailingData(t *testing.T) {
	setup()

	const source = `{
  "id": "reader-json-lax-trailing",
  "info": {"name": "reader json lax trailing", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"]}]
}
{"id": "hijack", "info": {"name": "x", "author": "y", "severity": "high"}}
`
	opts := executerOpts.Copy()
	opts.Options = opts.Options.Copy()
	opts.Options.NoStrictSyntax = true
	opts.Parser = templates.NewParser()
	parsed, err := templates.ParseTemplateFromReader(strings.NewReader(source), nil, opts)
	require.NoError(t, err)
	require.Equal(t, "reader-json-lax-trailing", parsed.ID)

	const comment = `{"id":"reader-json-lax-comment","info":{"name":"n","author":"a","severity":"info"},"http":[{"method":"GET","path":["{{BaseURL}}"]}]} # trailing comment
`
	opts = executerOpts.Copy()
	opts.Options = opts.Options.Copy()
	opts.Options.NoStrictSyntax = true
	opts.Parser = templates.NewParser()
	parsed, err = templates.ParseTemplateFromReader(strings.NewReader(comment), nil, opts)
	require.NoError(t, err)
	require.Equal(t, "reader-json-lax-comment", parsed.ID)
}

func TestParseTemplateUsesParserNoStrictSyntax(t *testing.T) {
	setup()

	const source = `{"id":"parser-lax","idz":"x","info":{"name":"n","author":"a","severity":"info"},"http":[{"method":"GET","path":["{{BaseURL}}"]}]}`
	opts := executerOpts.Copy()
	opts.Options = opts.Options.Copy()
	opts.Options.NoStrictSyntax = false
	parser := templates.NewParser()
	parser.NoStrictSyntax = true
	opts.Parser = parser
	parsed, err := templates.ParseTemplateFromReader(strings.NewReader(source), nil, opts)
	require.NoError(t, err)
	require.Equal(t, "parser-lax", parsed.ID)

	dir := t.TempDir()
	path := filepath.Join(dir, "parser-lax.json")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))
	opts = executerOpts.Copy()
	opts.Options = opts.Options.Copy()
	opts.Options.NoStrictSyntax = false
	freshParser := templates.NewParser()
	freshParser.NoStrictSyntax = true
	opts.Parser = freshParser
	parsed, err = templates.Parse(path, nil, opts)
	require.NoError(t, err)
	require.Equal(t, "parser-lax", parsed.ID)
}

func TestParseTemplateLaxAcceptsTrailingJSONFile(t *testing.T) {
	setup()

	const source = `{
  "id": "file-json-lax-trailing",
  "info": {"name": "file json lax trailing", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"]}]
}
{"id": "hijack", "info": {"name": "x", "author": "y", "severity": "high"}}
`
	dir := t.TempDir()
	path := filepath.Join(dir, "lax-trailing.json")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))
	parser := templates.NewParser()
	parser.NoStrictSyntax = true
	parsed, err := parser.ParseTemplate(path, disk.NewCatalog(""))
	require.NoError(t, err)
	template, ok := parsed.(*templates.Template)
	require.True(t, ok)
	require.Equal(t, "file-json-lax-trailing", template.ID)
}

func TestParserParseTemplateDecodesJSONWithByteOrderMark(t *testing.T) {
	setup()

	const source = "\xef\xbb\xbf" + `{
  "id": "parser-json-bom",
  "info": {"name": "parser json bom", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"]}]
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "bom.json")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))
	parsed, err := templates.NewParser().ParseTemplate(path, disk.NewCatalog(""))
	require.NoError(t, err)
	template, ok := parsed.(*templates.Template)
	require.True(t, ok)
	require.Equal(t, "parser-json-bom", template.ID)
	require.Len(t, template.RequestsHTTP, 1)
}
