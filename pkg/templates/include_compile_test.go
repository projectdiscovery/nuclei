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

// TestParseRejectsASignedTemplateWithAnInclude guards the signature of a
// template whose content comes from an include: the included file is not part of
// the bytes that were signed, so the template cannot be verified. The error says
// that, rather than the verification failure that reads like a corrupted file.
func TestParseRejectsASignedTemplateWithAnInclude(t *testing.T) {
	setup()

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("  users:\n    - admin\n"), 0o600))

	templatePath := filepath.Join(dir, "signed-with-include.yaml")
	source := "id: signed-with-include\ninfo:\n  name: signed with include\n  author: test\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/{{users}}\"\n    payloads:\n      # !include:" + childPath + "\n    matchers:\n      - type: status\n        status:\n          - 200\n# digest: 4a0a0047304502200c1f0e6c6a6f6f0d0e6a0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0221009a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b\n"
	require.NoError(t, os.WriteFile(templatePath, []byte(source), 0o600))

	options := executerOpts.Copy()
	options.Options = executerOpts.Options.Copy()
	options.Options.NoStrictSyntax = true
	options.TemplatePath = templatePath

	_, err := templates.Parse(templatePath, nil, options)
	require.Error(t, err)
	require.Contains(t, err.Error(), "carries include directives")
	require.Contains(t, err.Error(), "cannot be verified")
}
