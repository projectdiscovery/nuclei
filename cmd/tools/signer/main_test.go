package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	"github.com/stretchr/testify/require"
)

const (
	signerTestCert       = "../../../pkg/templates/signer/testdata/ci.crt"
	signerTestPrivateKey = "../../../pkg/templates/signer/testdata/ci-private-key.pem"
)

const httpTemplate = `id: signer-http

info:
  name: signer http
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - HTTP
`

// TestSignerSignsHTTPTemplate covers the tool on the template kind it could not
// read at all: compiling an http request needs the protocol pools registered
// under the execution id, and only the scan's runner used to initialize them, so
// every http template failed with "could not get dialer: dialers not
// initialized" before it could be signed.
func TestSignerSignsHTTPTemplate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-template.yaml")
	require.NoError(t, os.WriteFile(path, []byte(httpTemplate), 0o600))

	execOpts, err := defaultExecutorOpts(path)
	require.NoError(t, err)
	t.Cleanup(func() { protocolinit.Close(execOpts.Options.ExecutionId) })

	tmpl, err := templates.Parse(path, nil, execOpts)
	require.NoError(t, err)
	require.False(t, tmpl.Verified)

	templateSigner, err := signer.NewTemplateSignerFromFiles(signerTestCert, signerTestPrivateKey)
	require.NoError(t, err)
	require.NoError(t, templates.SignTemplate(templateSigner, path))

	certData, err := os.ReadFile(signerTestCert)
	require.NoError(t, err)
	verifier, err := signer.NewTemplateSigVerifier(certData)
	require.NoError(t, err)
	previous := signer.DefaultTemplateVerifiers
	t.Cleanup(func() { signer.DefaultTemplateVerifiers = previous })
	require.NoError(t, signer.AddSignerToDefault(verifier))

	verified, err := templates.VerifyTemplateSignature(path)
	require.NoError(t, err)
	require.True(t, verified)
}
