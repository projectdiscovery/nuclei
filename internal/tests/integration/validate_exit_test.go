//go:build integration
// +build integration

package integration_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const validateExitCodeTemplate = `id: %s

info:
  name: Validate exit code
  author: pdteam
  severity: info

%s`

const validateExitCodeCodeBlock = `code:
  - engine:
      - sh
      - -c
    source: "echo hello"
`

const validateExitCodeJavascriptBlock = `javascript:
  - code: |
      let value = 1;
`

const validateExitCodeRequestSignatureBlock = `signature: aws

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

const validateExitCodeHTTPBlock = `http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

// TestValidateExitStatusForTemplatesTheScanSkips asserts the exit status, not
// just the message: a CI gate reads the code. A scan refuses to load an unsigned
// code, javascript or request-signing template, and -validate says so, but it
// exits 0: signing happens after validation, and nuclei-templates validates its
// templates in CI before they are signed on merge.
func TestValidateExitStatusForTemplatesTheScanSkips(t *testing.T) {
	cases := []struct {
		id    string
		block string
	}{
		{"unsigned-code-validate-exit", validateExitCodeCodeBlock},
		{"unsigned-javascript-validate-exit", validateExitCodeJavascriptBlock},
		{"unsigned-request-signature-validate-exit", validateExitCodeRequestSignatureBlock},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			templatePath := filepath.Join(t.TempDir(), tc.id+".yaml")
			body := strings.Replace(validateExitCodeTemplate, "%s", tc.id, 1)
			body = strings.Replace(body, "%s", tc.block, 1)
			require.NoError(t, os.WriteFile(templatePath, []byte(body), 0o600))

			results, err := suite.runner.ArgsErrors(debug, nil, "-validate", "-t", templatePath)

			// NoError rather than a look for an exec.ExitError: a run that
			// timed out reports its exit error wrapped with %v, which As does
			// not see, so a timeout would pass the weaker check.
			require.NoError(t, err, "expected a zero exit, output=%v", results)
			output := strings.Join(results, "\n")
			require.Contains(t, output, "would be skipped by the scan")
			require.Contains(t, output, tc.id)
		})
	}
}

// TestValidateExitStatusForTemplateTheScanRuns keeps the change narrow: an
// unsigned http template is still run by a scan, so validation exits 0.
func TestValidateExitStatusForTemplateTheScanRuns(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-http-validate-exit.yaml")
	body := strings.Replace(validateExitCodeTemplate, "%s", "unsigned-http-validate-exit", 1)
	body = strings.Replace(body, "%s", validateExitCodeHTTPBlock, 1)
	require.NoError(t, os.WriteFile(templatePath, []byte(body), 0o600))

	_, err := suite.runner.ArgsErrors(debug, nil, "-validate", "-t", templatePath)
	require.NoError(t, err)
}
