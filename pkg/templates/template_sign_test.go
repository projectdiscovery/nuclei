package templates

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	"github.com/stretchr/testify/require"
)

func TestTemplateSignerSupportsProgrammaticImportedFiles(t *testing.T) {
	templateSigner, err := signer.NewTemplateSignerFromFiles("signer/testdata/ci.crt", "signer/testdata/ci-private-key.pem")
	require.NoError(t, err)

	importPath := filepath.Join(t.TempDir(), "import.js")
	require.NoError(t, os.WriteFile(importPath, []byte("programmatic import"), 0o600))
	template := &Template{ImportedFiles: []string{importPath}}
	templateData := []byte("id: programmatic-import")

	signature, err := templateSigner.Sign(templateData, template)
	require.NoError(t, err)
	signedData := append(templateData, []byte("\n"+signature)...)
	verified, err := templateSigner.Verify(signedData, template)
	require.NoError(t, err)
	require.True(t, verified)
}

func TestTemplateVerificationRejectsUnknownFields(t *testing.T) {
	initOnce()

	path := filepath.Join(t.TempDir(), "unknown-field.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`id: signer-unknown-field
info:
  name: signer unknown field
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    bogus_field: typo
    matchers:
      - type: word
        words:
          - HTTP
`), 0o600))

	_, err := VerifyTemplateSignature(path)
	require.ErrorContains(t, err, "bogus_field")
}

func TestTemplateVerificationReusesVerdictOnlyForSameContentAndVerifier(t *testing.T) {
	templateSigner, err := signer.NewTemplateSignerFromFiles("signer/testdata/ci.crt", "signer/testdata/ci-private-key.pem")
	require.NoError(t, err)
	defaultVerifiers := signer.DefaultTemplateVerifiers
	signer.DefaultTemplateVerifiers = append([]*signer.TemplateSigner{templateSigner}, defaultVerifiers...)
	t.Cleanup(func() {
		signer.DefaultTemplateVerifiers = defaultVerifiers
	})

	content := []byte("id: verification-cache")
	signature, err := templateSigner.Sign(content, &Template{})
	require.NoError(t, err)
	signed := append(content, []byte("\n"+signature)...)
	verify := func(data []byte) bool {
		template := &Template{Options: &protocols.ExecutorOptions{}, importedFileContentsCaptured: true}
		applyTemplateVerification(template, data)
		return template.Verified
	}

	require.True(t, verify(signed))

	// A reused verdict skips the signature check, which allocates.
	template := &Template{importedFileContentsCaptured: true}
	digest, err := templateVerificationDigest(signed, template)
	require.NoError(t, err)
	var verifier *signer.TemplateSigner
	require.Zero(t, testing.AllocsPerRun(10, func() {
		verifier = templateVerifier(template, signed, digest, true)
	}))
	require.Same(t, templateSigner, verifier)

	tampered := bytes.Replace(signed, []byte("verification-cache"), []byte("tampered-template"), 1)
	require.False(t, verify(tampered))

	signer.DefaultTemplateVerifiers = defaultVerifiers
	require.False(t, verify(signed))
}

// TestCanSignTemplatePathMatchesTheLoader covers a template the scan loads but
// the -sign walk skipped: it matched ".yaml" case-sensitively, so an upper-case
// extension stayed unsigned while the signing step reported success, and
// -disable-unsigned-templates then dropped the template from every scan.
func TestCanSignTemplatePathMatchesTheLoader(t *testing.T) {
	cases := map[string]bool{
		"template.yaml":     true,
		"template.YAML":     true,
		"dir/Template.Yaml": true,
		"template.json":     false,
		"template.yml":      false,
		"template.txt":      false,
		"notes.yaml.txt":    false,
	}

	for path, want := range cases {
		require.Equal(t, want, CanSignTemplatePath(path), "path %q", path)
	}
}

// A template holding fields the strict reader refuses is still signable when the
// signer is given the engine's no-strict-syntax option: that is the template the
// engine loads then, and signing it is what cmd/tools/signer -nss asks for.
func TestTemplateVerificationAcceptsUnknownFieldsWithNoStrictSyntax(t *testing.T) {
	initOnce()
	previous := defaultOpts
	// start from the options the package already initialized the protocol state
	// with, so the execution id the template is loaded under has its dialers.
	opts := previous.Copy()
	opts.NoStrictSyntax = true
	UseOptionsForSigner(opts)
	t.Cleanup(func() { UseOptionsForSigner(previous) })

	path := filepath.Join(t.TempDir(), "lax-field.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`id: signer-lax-field
info:
  name: signer lax field
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    bogus_field: typo
    matchers:
      - type: word
        words:
          - HTTP
`), 0o600))

	_, err := VerifyTemplateSignature(path)
	require.NoError(t, err)
}

func TestImportFileRefsResolvesSiblingFileFromDifferentCWD(t *testing.T) {
	initOnce()
	tplDir := t.TempDir()
	helperPath := filepath.Join(tplDir, "helper.js")
	require.NoError(t, os.WriteFile(helperPath, []byte("log('ok');"), 0o600))

	tplPath := filepath.Join(tplDir, "sibling-import.yaml")
	require.NoError(t, os.WriteFile(tplPath, []byte(`id: sibling-import
info:
  name: sibling import
  author: pdteam
  severity: info
javascript:
  - code: helper.js
`), 0o600))

	t.Chdir(t.TempDir())

	opts := defaultOpts.Copy()
	opts.AllowLocalFileAccess = true
	execOpts := &protocols.ExecutorOptions{
		Catalog:      disk.NewCatalog(tplDir),
		Options:      opts,
		TemplatePath: tplPath,
		Parser:       NewParser(),
	}
	bin, err := os.ReadFile(tplPath)
	require.NoError(t, err)

	tmpl, err := ParseTemplateFromReader(bytes.NewReader(bin), nil, execOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.ImportFileRefs(execOpts))
	require.Equal(t, []string{helperPath}, tmpl.GetFileImports())
	require.Len(t, tmpl.RequestsJavascript, 1)
	require.Equal(t, "log('ok');", tmpl.RequestsJavascript[0].Code)
}
