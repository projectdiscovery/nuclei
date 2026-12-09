package config

import "testing"

// filepath.FromSlash rewrites a URL's slashes on Windows, so a remote
// template URL reaches the extension check as
// `https:\\host\\t.json?raw=1`. The format must still come from the URL path.
func TestTemplateFormatFromWindowsMangledURL(t *testing.T) {
	cases := map[string]TemplateFormat{
		`https:\\host\\t.json?raw=1`: JSON,
		`https:\\host\\t.yaml?raw=1`: YAML,
		`https:\\host\\t.JSON`:       JSON,
	}
	for input, want := range cases {
		if got := GetTemplateFormatFromExt(input); got != want {
			t.Fatalf("%s: format is %v, want %v", input, got, want)
		}
		if !IsTemplate(input) {
			t.Fatalf("%s is not recognised as a template path", input)
		}
	}
}
