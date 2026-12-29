package config

import "testing"

// A fragment is never sent to the server, but a URL that names its file only
// there has always been read as a format hint for an endpoint without an
// extension, so it stays one. The path decides first, then the query, then the
// fragment, each read on its own so a fragment cannot leave the query's name as
// ".yaml#top", which is no extension at all.
func TestTemplateExtensionReadsTheFragmentLast(t *testing.T) {
	for rawURL, want := range map[string]string{
		"https://example.test/download#x.yaml":             ".yaml",
		"https://example.test/download?file=a.yaml#x.json": ".yaml",
		"https://example.test/download?file=a.yaml#top":    ".yaml",
		"https://example.test/a.json#x.yaml":               ".json",
		"https://example.test/api/raw?ref=v1.2#t.yaml":     ".yaml",
	} {
		if got := templateExtension(rawURL); got != want {
			t.Errorf("%s: extension %q, want %q", rawURL, got, want)
		}
	}
	if !IsTemplateURL("https://example.test/download#x.yaml") {
		t.Error("a URL naming its file in the fragment is the format hint it has always been")
	}
}

// The path's own extension still counts, in any case, with a query after it,
// and a file named only in the query is read as the loader's contract says.
func TestTemplateExtensionStillReadsThePathAndQueryName(t *testing.T) {
	for rawURL, want := range map[string]string{
		"https://example.test/a.yaml":                     ".yaml",
		"https://example.test/a.JSON?v=2":                 ".json",
		"https://example.test/download?file=a.yaml":       ".yaml",
		"https://example.test/download?file=a.yaml#top":   ".yaml",
		"https://example.test/download?file=a.yaml&r=1":   ".yaml",
		"https://example.test/download?v=1.2&file=a.json": ".json",
		"/tmp/templates/a.yaml":                           ".yaml",
		"templates/a.json":                                ".json",
	} {
		if got := templateExtension(rawURL); got != want {
			t.Errorf("%s: extension %q, want %q", rawURL, got, want)
		}
	}
}

// A URL with no template extension anywhere is a list of template URLs.
func TestTemplateExtensionNoneIsNotATemplate(t *testing.T) {
	for _, rawURL := range []string{
		"https://example.test/download",
		"https://example.test/list?page=2",
	} {
		if IsTemplateURL(rawURL) {
			t.Errorf("%s: read as a template", rawURL)
		}
	}
}
