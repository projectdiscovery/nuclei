//go:build integration
// +build integration

package integration_test

import (
	"errors"
	"os"
	"os/exec"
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
// just the message: a CI gate reads the code. -validate used to exit 0 for an
// unsigned code or javascript template while a scan refuses to load it at all.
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

			var exitErr *exec.ExitError
			require.True(t, errors.As(err, &exitErr), "expected a non-zero exit, got err=%v output=%v", err, results)
			require.NotEqual(t, 0, exitErr.ExitCode())
			require.Contains(t, strings.Join(results, "\n"), tc.id)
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
