//go:build integration
// +build integration

package integration_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const signExitGoodTemplate = `id: sign-exit-good

info:
  name: Sign exit good
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

// TestSignExitStatusForTemplateThatCannotBeSigned asserts the exit status, not
// the log: a step that signs a template set reads the code, and this used to
// exit 0 while reporting failed=1.
func TestSignExitStatusForTemplateThatCannotBeSigned(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(signExitGoodTemplate), 0o600))
	// invalid yaml, so signing fails for this one
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("id: broken\ninfo: [oops\n"), 0o600))

	output, err := runSign(t, dir)

	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "expected a non-zero exit, got err=%v output=%s", err, output)
	require.NotEqual(t, 0, exitErr.ExitCode())
	require.Contains(t, string(output), "failed=1")
}

// TestSignExitStatusForTemplatesThatAllSign keeps the change narrow: a set that
// signs cleanly still exits 0.
func TestSignExitStatusForTemplatesThatAllSign(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(signExitGoodTemplate), 0o600))

	output, err := runSign(t, dir)
	require.NoError(t, err, "output=%s", output)
	require.Contains(t, string(output), "success=1 failed=0")
}

// TestSignExitStatusForPathThatDoesNotExist covers a signing step pointed at the
// wrong directory: nothing is signed, so nothing succeeded, and the exit status
// has to say so rather than report success=0 failed=0.
func TestSignExitStatusForPathThatDoesNotExist(t *testing.T) {
	output, err := runSign(t, filepath.Join(t.TempDir(), "missing"))

	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "expected a non-zero exit, got err=%v output=%s", err, output)
	require.NotEqual(t, 0, exitErr.ExitCode())
}

// TestSignAcceptsTheExtensionTheLoaderAccepts covers a template the scan loads
// but the -sign walk skipped: the walk matched ".yaml" case-sensitively, so an
// upper-case extension stayed unsigned while the step reported success, and
// -disable-unsigned-templates then dropped the template from every scan.
func TestSignAcceptsTheExtensionTheLoaderAccepts(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "upper.YAML")
	require.NoError(t, os.WriteFile(templatePath, []byte(signExitGoodTemplate), 0o600))

	output, err := runSign(t, dir)
	require.NoError(t, err, "output=%s", output)
	require.Contains(t, string(output), "success=1 failed=0")

	signed, readErr := os.ReadFile(templatePath)
	require.NoError(t, readErr)
	require.Contains(t, string(signed), "# digest: ", "the template a scan loads was left unsigned")
}

func runSign(t *testing.T, templatePath string) ([]byte, error) {
	t.Helper()

	cmd := exec.Command(suite.binaryPath, "-sign", "-t", templatePath, "-nc")
	cmd.Env = append(os.Environ(),
		"XDG_CONFIG_HOME="+filepath.Join(t.TempDir(), "config"),
		"XDG_STATE_HOME="+filepath.Join(t.TempDir(), "state"),
		"XDG_CACHE_HOME="+filepath.Join(t.TempDir(), "cache"),
		"NUCLEI_USER_CERTIFICATE="+fixturePath(testCertFile),
		"NUCLEI_USER_PRIVATE_KEY="+fixturePath(testKeyFile),
	)
	return cmd.CombinedOutput()
}

// TestSignIgnoresFilesTheLoaderDoesNotLoad covers a template repository that
// keeps YAML next to its templates. The walk filters by extension, so it tried to
// sign .github/workflows/ci.yaml, could not parse it as a template, and with the
// exit status now set by the counters the run failed even though every template
// signed.
func TestSignIgnoresFilesTheLoaderDoesNotLoad(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(signExitGoodTemplate), 0o600))
	workflows := filepath.Join(dir, ".github", "workflows")
	require.NoError(t, os.MkdirAll(workflows, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(workflows, "ci.yaml"), []byte("name: CI\non: push\njobs: {}\n"), 0o600))
	helpers := filepath.Join(dir, "helpers")
	require.NoError(t, os.MkdirAll(helpers, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(helpers, "payload.yaml"), []byte("id: helper\n"), 0o600))

	output, err := runSign(t, dir)
	require.NoError(t, err, "output=%s", output)
	require.Contains(t, string(output), "success=1 failed=0")
}
