package utils

import "testing"

// TestGenerateVariablesAcceptsAnUpperCaseScheme checks that a target whose
// scheme is not lower case still produces the target variables, which the
// parser refuses otherwise.
func TestGenerateVariablesAcceptsAnUpperCaseScheme(t *testing.T) {
	lower := GenerateVariables("http://example.com/a?b=1", false, nil)
	upper := GenerateVariables("HTTP://example.com/a?b=1", false, nil)

	for _, key := range []string{"BaseURL", "RootURL", "Hostname", "Host", "Port", "Path", "File", "Scheme"} {
		if upper[key] == nil || upper[key] == "" {
			t.Fatalf("%s is empty for a target with an upper-case scheme: %#v", key, upper)
		}
	}
	if upper["Scheme"] != "http" {
		t.Fatalf("expected the lower-case scheme, got %v", upper["Scheme"])
	}
	if upper["BaseURL"] != lower["BaseURL"] || upper["Hostname"] != lower["Hostname"] || upper["Path"] != lower["Path"] {
		t.Fatalf("an upper-case scheme changed the target: %#v against %#v", upper, lower)
	}
}

// TestGenerateVariablesKeepsATargetWithoutAScheme checks that the retry does
// not touch a target that carries no scheme.
func TestGenerateVariablesKeepsATargetWithoutAScheme(t *testing.T) {
	vars := GenerateVariables("example.com:8443/a", false, nil)
	if vars["Hostname"] != "example.com:8443" {
		t.Fatalf("unexpected Hostname: %v", vars["Hostname"])
	}
	if vars["Scheme"] != "" {
		t.Fatalf("a scheme was invented: %v", vars["Scheme"])
	}
}

// TestGenerateVariablesFileForARootPath checks that the root path has no file
// name, whether or not the target carries the trailing slash.
func TestGenerateVariablesFileForARootPath(t *testing.T) {
	for _, target := range []string{"http://example.com", "http://example.com/"} {
		vars := GenerateVariables(target, false, nil)
		if vars["File"] != "" {
			t.Fatalf("%s: expected no file name, got %v", target, vars["File"])
		}
	}
}

// TestGetJsonFieldsAcceptsAnUpperCaseScheme checks that the fields written to a
// result are filled for a target whose scheme is not lower case.
func TestGetJsonFieldsAcceptsAnUpperCaseScheme(t *testing.T) {
	fields := GetJsonFieldsFromURL("HTTPS://example.com/a/b?c=1")
	if fields.Host != "example.com" || fields.Scheme != "https" || fields.Path != "/a/b" || fields.Port != "443" {
		t.Fatalf("unexpected fields for a target with an upper-case scheme: %#v", fields)
	}
	if fields.URL == "" {
		t.Fatal("the url field is empty for a target with an upper-case scheme")
	}
}
