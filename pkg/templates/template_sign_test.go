package templates

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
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

// TestSignTemplateRefusesAnIncludeDirective guards signing a template whose
// content comes from an include: the included file is not part of the signed
// bytes, so the signed file would be rejected when it is loaded. The file is left
// as it was rather than written with a digest that makes it unloadable.
func TestSignTemplateRefusesAnIncludeDirective(t *testing.T) {
	initOnce()

	dir := t.TempDir()
	child := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(child, []byte("  users:\n    - admin\n"), 0o600))

	path := filepath.Join(dir, "signed-include.yaml")
	source := "id: signed-include\ninfo:\n  name: signed include\n  author: test\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/{{users}}\"\n    payloads:\n      # !include:" + child + "\n    matchers:\n      - type: status\n        status:\n          - 200\n"
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))

	templateSigner, err := signer.NewTemplateSignerFromFiles("signer/testdata/ci.crt", "signer/testdata/ci-private-key.pem")
	require.NoError(t, err)

	err = SignTemplate(templateSigner, path)
	require.ErrorContains(t, err, "cannot be signed")

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, source, string(after), "the refused template was written anyway")
}

// TestRefuseIncludeForSigning guards the shared refusal both signing entry points
// ask: the command line signer and the SDK's SignTemplate. A template whose
// content comes from an include cannot be signed into something the loader
// accepts, because the included content is not part of the signed bytes.
func TestRefuseIncludeForSigning(t *testing.T) {
	require.ErrorIs(t, RefuseIncludeForSigning([]byte("payloads:\n  # !include:child.yaml\n")), ErrIncludeCannotBeSigned)
	require.NoError(t, RefuseIncludeForSigning([]byte("id: plain\ninfo:\n  name: plain\n")))
}

// The retired key leaked because signing loads templates that are already signed,
// and loading a signed JavaScript template runs its init code.
func TestSigningWithProjectDiscoveryKeyRunsNoTemplateCode(t *testing.T) {
	cert, err := os.ReadFile("signer/testdata/ci.crt")
	require.NoError(t, err)
	templateSigner, err := signer.NewTemplateSignerFromFiles("signer/testdata/ci.crt", "signer/testdata/ci-private-key.pem")
	require.NoError(t, err)

	oldCert, oldVerifiers, oldLogger := keys.NucleiCert, signer.DefaultTemplateVerifiers, gologger.DefaultLogger
	keys.NucleiCert, signer.DefaultTemplateVerifiers = cert, []*signer.TemplateSigner{templateSigner}
	t.Cleanup(func() {
		keys.NucleiCert, signer.DefaultTemplateVerifiers, gologger.DefaultLogger = oldCert, oldVerifiers, oldLogger
	})

	logs := &logCapture{}
	gologger.DefaultLogger = &gologger.Logger{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(logs)

	path := filepath.Join(t.TempDir(), "leak.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`id: leak

info:
  name: Leak
  author: test
  severity: info

javascript:
  - init: |
      throw new Error("template code ran");
    code: |
      Export(true);
    args:
      Host: "{{Host}}"
      Port: "1"
`), 0o600))

	require.NoError(t, SignTemplate(templateSigner, path))
	signed, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(signed), "\n"+signer.SignaturePatternV2)

	// CI signs the whole repository again on each push.
	require.NoError(t, SignTemplate(templateSigner, path))
	again, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, string(signed), string(again))
	require.NotContains(t, logs.String(), "template code ran")

	// The same file does run its code when it is loaded normally.
	_, _, err = getTemplate(path)
	require.Contains(t, logs.String()+fmt.Sprint(err), "template code ran")
}

type logCapture struct{ strings.Builder }

func (l *logCapture) Write(data []byte, _ levels.Level) { l.Builder.Write(data) }
