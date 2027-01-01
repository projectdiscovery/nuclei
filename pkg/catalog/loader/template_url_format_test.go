package loader

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
)

// A remote template URL keeps its format when the loader picks it up: the
// parser chooses YAML or JSON decoding from the extension, so a URL with a
// query string must still read as the format its path names.
func TestRemoteTemplateURLKeepsItsFormat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("id: fetched\n"))
	}))
	defer server.Close()
	allowed := []string{serverHost(t, server.URL)}

	cases := map[string]config.TemplateFormat{
		"/t.yaml":           config.YAML,
		"/t.yaml?raw=1":     config.YAML,
		"/t.YAML":           config.YAML,
		"/t.json":           config.JSON,
		"/t.json?raw=1":     config.JSON,
		"/t.JSON?v=2":       config.JSON,
		"/t.json?raw=1#top": config.JSON,
		// The file is named only in the query, so the URL path carries no
		// extension of its own.
		"/download?file=t.yaml": config.YAML,
	}
	for suffix, want := range cases {
		t.Run(suffix, func(t *testing.T) {
			result := getRemoteContent(server.URL+suffix, allowed, Template)
			if result.Error != nil {
				t.Fatalf("unexpected error: %v", result.Error)
			}
			if len(result.Content) != 1 {
				t.Fatalf("expected one template URL, got %v", result.Content)
			}
			templateURL := result.Content[0]
			if !config.IsTemplate(templateURL) {
				t.Fatalf("%s is not recognised as a template path", templateURL)
			}
			if got := config.GetTemplateFormatFromExt(templateURL); got != want {
				t.Fatalf("%s: format is %v, want %v", templateURL, got, want)
			}
		})
	}
}

// A templates-editor URL that already names a template file is not given a
// second extension, whatever the case of the extension.
func TestTemplatesEditorURLKeepsUppercaseExtension(t *testing.T) {
	for _, input := range []string{
		"https://cloud.projectdiscovery.io/templates/abc.YAML",
		"https://cloud.projectdiscovery.io/templates/abc.yaml",
		"https://cloud.projectdiscovery.io/templates/abc.json",
	} {
		if got := handleTemplatesEditorURLs(input); got != input {
			t.Fatalf("%s was rewritten to %s", input, got)
		}
	}
}
