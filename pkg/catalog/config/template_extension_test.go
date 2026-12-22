package config

import "testing"

// A remote template URL names its file in the path, and sometimes only in the
// query ("/download?file=t.yaml"), which the server does receive. A fragment is
// never sent, so a name there describes nothing the server serves and must not
// make the URL a template: the parser would pick a decoder for a file it never
// asked for.
func TestTemplateExtensionFromURLPathOrQuery(t *testing.T) {
	for _, rawURL := range []string{
		"https://example.test/download#x.yaml",
		"https://example.test/template#x.json",
	} {
		if ext := templateExtension(rawURL); ext != "" {
			t.Errorf("%s: extension %q, want none", rawURL, ext)
		}
		if IsTemplateURL(rawURL) {
			t.Errorf("%s: IsTemplateURL true, want false", rawURL)
		}
	}
}

// The path's own extension still counts, in any case, with a query after it,
// and a file named only in the query is read as the loader's contract says.
func TestTemplateExtensionStillReadsThePathAndQueryName(t *testing.T) {
	for rawURL, want := range map[string]string{
		"https://example.test/a.yaml":           ".yaml",
		"https://example.test/a.JSON?v=2":       ".json",
		"https://example.test/download?file=a.yaml": ".yaml",
		"/tmp/templates/a.yaml":                 ".yaml",
		"templates/a.json":                      ".json",
	} {
		if got := templateExtension(rawURL); got != want {
			t.Errorf("%s: extension %q, want %q", rawURL, got, want)
		}
	}
}

// The formats the loader's own table pins, checked here because that package
// does not build on every machine: the path decides first, a query-only name
// still counts, and the case of the extension never matters.
func TestTemplateFormatMatchesTheLoadersTable(t *testing.T) {
	cases := map[string]TemplateFormat{
		"https://example.test/t.yaml":            YAML,
		"https://example.test/t.yaml?raw=1":      YAML,
		"https://example.test/t.YAML":            YAML,
		"https://example.test/t.json":            JSON,
		"https://example.test/t.json?raw=1":      JSON,
		"https://example.test/t.JSON?v=2":        JSON,
		"https://example.test/t.json?raw=1#top":  JSON,
		"https://example.test/download?file=t.yaml": YAML,
	}
	for rawURL, want := range cases {
		if got := GetTemplateFormatFromExt(rawURL); got != want {
			t.Errorf("%s: format %v, want %v", rawURL, got, want)
		}
	}
}
