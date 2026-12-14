//go:build integration
// +build integration

package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const keyPairMismatchTemplate = `id: key-pair-mismatch

info:
  name: Key pair mismatch
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

// TestSignRefusesAKeyThatDoesNotMatchTheCertificate covers a keys folder that
// holds one certificate and another key: the signer was built anyway, so -sign
// rewrote the template with a signature that never verifies and reported the
// template as signed.
func TestSignRefusesAKeyThatDoesNotMatchTheCertificate(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "template.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(keyPairMismatchTemplate), 0o600))

	otherKeyPath := filepath.Join(t.TempDir(), "other-private-key.pem")
	require.NoError(t, os.WriteFile(otherKeyPath, newForeignPrivateKey(t), 0o600))

	output, err := runSignWithKeys(t, dir, fixturePath(testCertFile), otherKeyPath)

	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "expected a non-zero exit, got err=%v output=%s", err, output)
	require.NotEqual(t, 0, exitErr.ExitCode())
	require.Contains(t, string(output), "does not match")

	signed, readErr := os.ReadFile(templatePath)
	require.NoError(t, readErr)
	require.NotContains(t, string(signed), "# digest: ", "the template was rewritten with a signature that cannot verify")
}

// TestSignWritesASignatureThatVerifies keeps the guard from blocking the
// key-pair that does belong together.
func TestSignWritesASignatureThatVerifies(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "template.yaml"), []byte(keyPairMismatchTemplate), 0o600))

	output, err := runSignWithKeys(t, dir, fixturePath(testCertFile), fixturePath(testKeyFile))
	require.NoError(t, err, "output=%s", output)

	signed, readErr := os.ReadFile(filepath.Join(dir, "template.yaml"))
	require.NoError(t, readErr)
	require.Contains(t, string(signed), "# digest: ")
}

// newForeignPrivateKey returns a private key that belongs to no certificate in
// the fixtures, so pairing it with one produces a mismatched key-pair.
func newForeignPrivateKey(t *testing.T) []byte {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	certTemplate := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "another-user"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, &certTemplate, &certTemplate, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)
	require.NotEmpty(t, der)

	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "PD NUCLEI USER PRIVATE KEY", Bytes: keyDER})
}

func runSignWithKeys(t *testing.T, templatePath, certPath, keyPath string) ([]byte, error) {
	t.Helper()

	cmd := exec.Command(suite.binaryPath, "-sign", "-t", templatePath, "-nc")
	cmd.Env = append(os.Environ(),
		"XDG_CONFIG_HOME="+filepath.Join(t.TempDir(), "config"),
		"XDG_STATE_HOME="+filepath.Join(t.TempDir(), "state"),
		"XDG_CACHE_HOME="+filepath.Join(t.TempDir(), "cache"),
		"NUCLEI_USER_CERTIFICATE="+certPath,
		"NUCLEI_USER_PRIVATE_KEY="+keyPath,
	)
	return cmd.CombinedOutput()
}
