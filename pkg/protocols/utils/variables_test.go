package utils

import (
	"context"
	"reflect"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestHTTPVariables(t *testing.T) {
	baseURL := "http://localhost:9001/test/123"
	parsed, _ := urlutil.Parse(baseURL)
	// trailing slash is only true when both target/inputURL and payload {{BaseURL}}/xyz both have slash
	values := GenerateVariables(parsed, false, nil)

	require.Equal(t, values["BaseURL"], parsed.String(), "incorrect baseurl")
	require.Equal(t, values["RootURL"], "http://localhost:9001", "incorrect rootURL")
	require.Equal(t, values["Host"], "localhost", "incorrect domain name")
	require.Equal(t, values["Path"], "/test", "incorrect path")
	require.Equal(t, values["File"], "123", "incorrect file")
	require.Equal(t, values["Port"], "9001", "incorrect port number")
	require.Equal(t, values["Scheme"], "http", "incorrect scheme")
	require.Equal(t, values["Hostname"], "localhost:9001", "incorrect hostname")

	baseURL = "https://example.com"
	parsed, _ = urlutil.Parse(baseURL)
	values = GenerateVariables(parsed, false, nil)

	require.Equal(t, values["BaseURL"], parsed.String(), "incorrect baseurl")
	require.Equal(t, values["Host"], "example.com", "incorrect domain name")
	require.Equal(t, values["RootURL"], "https://example.com", "incorrect rootURL")
	require.Equal(t, values["Path"], "", "incorrect path")
	require.Equal(t, values["Port"], "443", "incorrect port number")
	require.Equal(t, values["Scheme"], "https", "incorrect scheme")
	require.Equal(t, values["Hostname"], "example.com", "incorrect hostname")

	baseURL = "ftp://foobar.com/"
	parsed, _ = urlutil.Parse(baseURL)
	values = GenerateVariables(parsed, false, nil)

	require.Equal(t, values["BaseURL"], parsed.String(), "incorrect baseurl")
	require.Equal(t, values["Host"], "foobar.com", "incorrect domain name")
	require.Equal(t, values["RootURL"], "ftp://foobar.com", "incorrect rootURL")
	require.Equal(t, values["Path"], "/", "incorrect path")
	require.Equal(t, values["Port"], "", "incorrect port number") // Unsupported protocol results in a blank port
	require.Equal(t, values["Scheme"], "ftp", "incorrect scheme")
	require.Equal(t, values["Hostname"], "foobar.com", "incorrect hostname")

	baseURL = "http://scanme.sh"
	ctxArgs := contextargs.NewWithInput(context.Background(), baseURL)
	ctxArgs.MetaInput.CustomIP = "1.2.3.4"
	values = GenerateVariablesWithContextArgs(ctxArgs, true)

	require.Equal(t, values["BaseURL"], baseURL, "incorrect baseurl")
	require.Equal(t, values["Host"], "scanme.sh", "incorrect domain name")
	require.Equal(t, values["RootURL"], "http://scanme.sh", "incorrect rootURL")
	require.Equal(t, values["Path"], "", "incorrect path")
	require.Equal(t, values["Port"], "80", "incorrect port number")
	require.Equal(t, values["Scheme"], "http", "incorrect scheme")
	require.Equal(t, values["Hostname"], "scanme.sh", "incorrect hostname")
	require.Equal(t, values["ip"], "1.2.3.4", "incorrect ip")
}

func TestGenerateDNSVariables(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected map[string]interface{}
	}{
		{
			name:  "simple domain",
			input: "www.projectdiscovery.io",
			expected: map[string]interface{}{
				"FQDN": "www.projectdiscovery.io",
				"RDN":  "projectdiscovery.io",
				"DN":   "projectdiscovery",
				"TLD":  "io",
				"SD":   "www",
			},
		},
		{
			name:  "multi label public suffix",
			input: "api.service.example.co.uk",
			expected: map[string]interface{}{
				"FQDN": "api.service.example.co.uk",
				"RDN":  "example.co.uk",
				"DN":   "example",
				"TLD":  "co.uk",
				"SD":   "api.service",
			},
		},
		{
			name:  "trailing dot",
			input: "www.projectdiscovery.io.",
			expected: map[string]interface{}{
				"FQDN": "www.projectdiscovery.io.",
				"RDN":  "projectdiscovery.io",
				"DN":   "projectdiscovery",
				"TLD":  "io",
				"SD":   "www",
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			vars := GenerateDNSVariables(testCase.input)
			require.Equal(t, testCase.expected, vars, "could not get dns variables")
		})
	}
}

func TestGenerateVariablesForDNS(t *testing.T) {
	vars := GenerateVariables("www.projectdiscovery.io", false, nil)
	expected := map[string]interface{}{
		"FQDN": "www.projectdiscovery.io",
		"RDN":  "projectdiscovery.io",
		"DN":   "projectdiscovery",
		"TLD":  "io",
		"SD":   "www",
	}
	checkResults(t, vars, expected)
}

func TestGenerateVariablesForTCP(t *testing.T) {
	vars := GenerateVariables("127.0.0.1:5431", false, nil)
	expected := map[string]interface{}{
		"Host":     "127.0.0.1",
		"Port":     "5431",
		"Hostname": "127.0.0.1:5431",
	}
	checkResults(t, vars, expected)

	vars = GenerateVariables("127.0.0.1", false, nil)
	expected = map[string]interface{}{
		"Host":     "127.0.0.1",
		"Hostname": "127.0.0.1",
	}
	checkResults(t, vars, expected)
}

func TestGenerateWhoISVariables(t *testing.T) {
	vars := GenerateVariables("https://example.com", false, nil)
	expected := map[string]interface{}{
		"Host": "example.com", "Hostname": "example.com", "Input": "https://example.com",
	}
	checkResults(t, vars, expected)

	vars = GenerateVariables("https://example.com:8080", false, nil)
	expected = map[string]interface{}{
		"Host": "example.com", "Hostname": "example.com:8080", "Input": "https://example.com:8080",
	}
	checkResults(t, vars, expected)
}

func TestGetWebsocketVariables(t *testing.T) {
	baseURL := "ws://127.0.0.1:40221"
	parsed, _ := urlutil.Parse(baseURL)
	vars := GenerateVariables(parsed, false, nil)
	expected := map[string]interface{}{
		"Host":     "127.0.0.1",
		"Hostname": "127.0.0.1:40221",
		"Scheme":   "ws",
		"Path":     "",
	}
	checkResults(t, vars, expected)

	baseURL = "ws://127.0.0.1:40221/test?var=test"
	parsed, _ = urlutil.Parse(baseURL)
	vars = GenerateVariables(parsed, false, nil)
	expected = map[string]interface{}{
		"Host":     "127.0.0.1",
		"Hostname": "127.0.0.1:40221",
		"Scheme":   "ws",
		"Path":     "/test?var=test",
	}
	checkResults(t, vars, expected)
}

// checkResults returns true if mapSubset is a subset of mapSet otherwise false
func checkResults(t *testing.T, mapSet interface{}, mapSubset interface{}) {

	got := reflect.ValueOf(mapSet)
	expected := reflect.ValueOf(mapSubset)

	require.Greater(t, len(expected.MapKeys()), 0, "failed expected value is empty")
	require.Greater(t, len(got.MapKeys()), 0, "failed expected value is empty")

	require.LessOrEqual(t, len(expected.MapKeys()), len(got.MapKeys()), "failed return value more than expected")

	iterMapSubset := expected.MapRange()

	for iterMapSubset.Next() {
		k := iterMapSubset.Key()
		v := iterMapSubset.Value()

		value := got.MapIndex(k)

		if !value.IsValid() || v.Interface() != value.Interface() {
			require.Equal(t, value, v, "failed return value is not equal to expected")
		}
	}
}

// An escape in the path names a different resource than the character it stands
// for: %2F is data inside a segment while "/" ends it, and %3F is not a query.
// A template builds its request from {{BaseURL}}, so an escape dropped there
// sends the scan to a target that was never asked for.
func TestBaseURLKeepsTheEscapedPath(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"http://127.0.0.1:8000/a%2Fb", "http://127.0.0.1:8000/a%2Fb"},
		{"http://127.0.0.1:8000/a%3Fb", "http://127.0.0.1:8000/a%3Fb"},
		{"http://127.0.0.1:8000/a%20b", "http://127.0.0.1:8000/a%20b"},
		{"http://127.0.0.1:8000/50%25/x", "http://127.0.0.1:8000/50%25/x"},
		// The query is {{Query}}'s, not {{BaseURL}}'s: rendering the escaped
		// path through net/url appended it a second time.
		{"http://127.0.0.1:8000/p?q=%2F&r=1", "http://127.0.0.1:8000/p"},
	} {
		parsed, err := urlutil.Parse(tc.raw)
		require.NoError(t, err)

		vars := GenerateVariables(parsed, false, nil)
		require.Equal(t, tc.want, vars["BaseURL"], tc.raw)
		require.Equal(t, tc.want, vars["Input"], tc.raw)
	}
}

// The http protocol enables removeTrailingSlash for templates that build on
// {{BaseURL}}. The slash comes off the decoded path there, so it has to come off
// the escaped path too, or EscapedPath falls back to the decoded path and
// /a%2Fb/ and /a/b/ end up as the same request.
func TestBaseURLKeepsTheEscapedPathWithoutTrailingSlash(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"http://127.0.0.1:8000/a%2Fb/", "http://127.0.0.1:8000/a%2Fb"},
		{"http://127.0.0.1:8000/a%3Fb/", "http://127.0.0.1:8000/a%3Fb"},
		{"http://127.0.0.1:8000/a/b/", "http://127.0.0.1:8000/a/b"},
		{"http://127.0.0.1:8000/", "http://127.0.0.1:8000"},
		// The decoded path ends in a slash for %2F too, but that slash is
		// part of the segment, not a trailing slash to trim.
		{"http://127.0.0.1:8000/a%2F", "http://127.0.0.1:8000/a%2F"},
		{"http://127.0.0.1:8000/%2F", "http://127.0.0.1:8000/%2F"},
	} {
		parsed, err := urlutil.Parse(tc.raw)
		require.NoError(t, err)

		require.Equal(t, tc.want, GenerateVariables(parsed, true, nil)["BaseURL"], tc.raw)
	}
}

// Relative targets and local paths carry escapes and spaces in Path itself, so
// they are already in the form the target was written in and must pass through
// without being escaped again.
func TestBaseURLKeepsRelativePathsAsWritten(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"/a%2Fb", "/a%2Fb"},
		{"/a%3Fb", "/a%3Fb"},
		{"/tmp/my file.txt", "/tmp/my file.txt"},
	} {
		parsed, err := urlutil.Parse(tc.raw)
		require.NoError(t, err)

		vars := GenerateVariables(parsed, false, nil)
		require.Equal(t, tc.want, vars["BaseURL"], tc.raw)
		require.Equal(t, tc.want, vars["Input"], tc.raw)

		vars = GenerateVariables(tc.raw, true, nil)
		require.Equal(t, tc.want, vars["BaseURL"], tc.raw)
		require.Equal(t, tc.want, vars["Input"], tc.raw)
	}
}
