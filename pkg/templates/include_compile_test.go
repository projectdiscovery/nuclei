package templates_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// TestParseExpandsIncludesInTheCompiledTemplate guards the template that is
// compiled, not the one that is inspected: the loader preprocesses the file to
// read its metadata, but the compile path used to decode the file again without
// expanding the include, so the scan ran without the payloads the template
// pulled in.
func TestParseExpandsIncludesInTheCompiledTemplate(t *testing.T) {
	setup()

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("  users:\n    - admin\n    - root\n"), 0o600))

	templatePath := filepath.Join(dir, "included-payloads.yaml")
	source := "id: included-payloads\ninfo:\n  name: included payloads\n  author: test\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/{{users}}\"\n    payloads:\n      # !include:" + childPath + "\n    matchers:\n      - type: status\n        status:\n          - 200\n"
	require.NoError(t, os.WriteFile(templatePath, []byte(source), 0o600))

	options := executerOpts.Copy()
	// a copy of the scan options, because the default options are shared by the
	// tests of this package and a strictness set on them would leak
	options.Options = executerOpts.Options.Copy()
	options.Options.NoStrictSyntax = true
	options.TemplatePath = templatePath

	parsed, err := templates.Parse(templatePath, nil, options)
	require.NoError(t, err)
	require.NotNil(t, parsed)
	require.NotEmpty(t, parsed.RequestsHTTP)

	request := parsed.RequestsHTTP[0]
	require.Contains(t, request.Payloads, "users", "the payload the template included is missing from the compiled request")
	values, ok := request.Payloads["users"].([]interface{})
	require.True(t, ok, "the included payload is not a list: %#v", request.Payloads["users"])
	require.Equal(t, []interface{}{"admin", "root"}, values)
}
