package templates_test

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const importOutsideHomeTemplate = `id: sign-import

info:
  name: Sign Import
  author: pdteam
  severity: info

code:
  - engine:
      - sh
      - -c
    source: helper.sh
`

// TestSignTemplateReadsTheTemplatesOwnImports covers a template whose helper
// file sits next to it, outside the templates directory and outside the home
// directory. The helper is part of what the signature covers, so signing and
// verifying read it instead of failing on the scan sandbox.
func TestSignTemplateReadsTheTemplatesOwnImports(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	helperPath := filepath.Join(dir, "helper.sh")
	require.NoError(t, os.WriteFile(helperPath, []byte("echo hello\n"), 0o600))
	templatePath := filepath.Join(dir, "sign-import.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importOutsideHomeTemplate), 0o600))

	require.NoError(t, templates.SignTemplate(templateSigner, templatePath))

	verified, err := templates.VerifyTemplateSignature(templatePath)
	require.NoError(t, err)
	require.True(t, verified)

	// The helper is part of the signed content: changing it invalidates the
	// signature, which is why it has to be read at all.
	require.NoError(t, os.WriteFile(helperPath, []byte("echo tampered\n"), 0o600))
	verified, err = templates.VerifyTemplateSignature(templatePath)
	require.NoError(t, err)
	require.False(t, verified, "the helper is part of what was signed")
}

// An import that exists but cannot be read is an error naming the file, not a
// template signed as if the reference were inline code.
func TestSignTemplateReportsAnUnreadableImport(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	helperPath := filepath.Join(dir, "helper.sh")
	require.NoError(t, os.WriteFile(helperPath, []byte("echo hello\n"), 0o600))
	require.NoError(t, os.Chmod(helperPath, 0o000))
	t.Cleanup(func() {
		_ = os.Chmod(helperPath, 0o600)
	})
	if _, err := os.ReadFile(helperPath); err == nil {
		t.Skip("file permissions are not enforced for this user")
	}

	templatePath := filepath.Join(dir, "sign-import.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importOutsideHomeTemplate), 0o600))

	_, _, err := templates.SignTemplateImports(templateSigner, templatePath)
	require.ErrorContains(t, err, "helper.sh", "the error names the import that could not be read")

	// The template is left as it was.
	body, readErr := os.ReadFile(templatePath)
	require.NoError(t, readErr)
	require.NotContains(t, string(body), "# digest: ")
}

const importWithPayloadTemplate = `id: sign-import-payload

info:
  name: Sign Import Payload
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/{{users}}"
    payloads:
      users: users.txt
    attack: clusterbomb
    matchers:
      - type: word
        words:
          - ok
`

// A payload file is loaded through the same loader as a helper, but the
// signature does not bind it, so -sign must not report it as an import.
func TestSignTemplateImportsLeavesPayloadFilesOut(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "users.txt"), []byte("admin\n"), 0o600))
	templatePath := filepath.Join(dir, "sign-payload.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importWithPayloadTemplate), 0o600))

	imports, written, err := templates.SignTemplateImports(templateSigner, templatePath)
	require.NoError(t, err)
	require.True(t, written)
	require.Empty(t, imports, "a payload file is not part of the signed content")
}

// The imports the signature binds are reported, so a user can see what was
// signed rather than guessing.
func TestSignTemplateImportsReportsWhatItBound(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	helperPath := filepath.Join(dir, "helper.sh")
	require.NoError(t, os.WriteFile(helperPath, []byte("echo hello\n"), 0o600))
	templatePath := filepath.Join(dir, "sign-import.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importOutsideHomeTemplate), 0o600))

	imports, written, err := templates.SignTemplateImports(templateSigner, templatePath)
	require.NoError(t, err)
	require.True(t, written)
	require.Equal(t, []string{helperPath}, imports, "the file that was opened, not the reference as written")
}

const importRelativeToTemplatesRoot = `id: sign-import-root

info:
  name: Sign Import Root
  author: pdteam
  severity: info

code:
  - engine:
      - sh
      - -c
    source: protocols/code/pyfile.py
`

// TestSignTemplateReadsAnImportRelativeToTheWorkingDirectory covers a template
// that names its helper relative to the directory nuclei was started from, the
// way the integration fixtures do. Joining that reference with the template's
// own directory produces a doubled path, so signing has to fall back to the
// reference as written instead of failing.
func TestSignTemplateReadsAnImportRelativeToTheWorkingDirectory(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	root := t.TempDir()
	codeDir := filepath.Join(root, "protocols", "code")
	require.NoError(t, os.MkdirAll(codeDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(codeDir, "pyfile.py"), []byte("print('hello')\n"), 0o600))
	templatePath := filepath.Join(codeDir, "py-file.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importRelativeToTemplatesRoot), 0o600))

	t.Chdir(root)

	imports, written, err := templates.SignTemplateImports(templateSigner, templatePath)
	require.NoError(t, err)
	require.True(t, written)
	require.Equal(t, []string{filepath.Join(codeDir, "pyfile.py")}, imports)

	verified, err := templates.VerifyTemplateSignature(templatePath)
	require.NoError(t, err)
	require.True(t, verified)
}

// TestSignTemplateImportsReportsNothingWrittenForAVerifiedTemplate covers the
// second result: a template that already verifies is left alone, so a caller
// must not report that it was signed by this run.
func TestSignTemplateImportsReportsNothingWrittenForAVerifiedTemplate(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	helperPath := filepath.Join(dir, "helper.sh")
	require.NoError(t, os.WriteFile(helperPath, []byte("echo hello\n"), 0o600))
	templatePath := filepath.Join(dir, "sign-import.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importOutsideHomeTemplate), 0o600))

	_, written, err := templates.SignTemplateImports(templateSigner, templatePath)
	require.NoError(t, err)
	require.True(t, written)

	signed, err := os.ReadFile(templatePath)
	require.NoError(t, err)

	imports, written, err := templates.SignTemplateImports(templateSigner, templatePath)
	require.NoError(t, err)
	require.False(t, written, "an already verified template is not signed again")
	require.Equal(t, []string{helperPath}, imports)

	after, err := os.ReadFile(templatePath)
	require.NoError(t, err)
	require.Equal(t, signed, after, "the file is left as it was")
}

// TestSignTemplateRefusesANonRegularImport covers an import that is not a
// regular file. A scan refuses such a path in defaultLoadHelperFile, and here
// reading it would never end: a FIFO blocks until a writer appears, and a device
// such as /dev/zero never stops producing. Signing refuses it before opening.
func TestSignTemplateRefusesANonRegularImport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a named pipe needs a unix system call")
	}
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	helperPath := filepath.Join(dir, "helper.sh")
	require.NoError(t, syscall.Mkfifo(helperPath, 0o600))
	templatePath := filepath.Join(dir, "sign-import-fifo.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importOutsideHomeTemplate), 0o600))

	err := templates.SignTemplate(templateSigner, templatePath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not a regular file")
}
