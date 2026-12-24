package signer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func readTestSigningPair(t *testing.T) (cert, key []byte) {
	t.Helper()

	cert, err := os.ReadFile("testdata/ci.crt")
	require.NoError(t, err)

	key, err = os.ReadFile("testdata/ci-private-key.pem")
	require.NoError(t, err)

	return cert, key
}

// newForeignPrivateKey returns a PEM encoded private key that belongs to no
// certificate in the fixtures, standing in for a second user's key.
func newForeignPrivateKey(t *testing.T) []byte {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: PrivateKeyType, Bytes: keyDER})
}

// TestNewTemplateSignerRejectsAKeyThatDoesNotMatchTheCertificate covers a keys
// folder that holds one certificate and another key: building a signer from it
// must fail, or -sign writes signatures the certificate cannot verify.
func TestNewTemplateSignerRejectsAKeyThatDoesNotMatchTheCertificate(t *testing.T) {
	cert, _ := readTestSigningPair(t)
	otherKey := newForeignPrivateKey(t)

	_, err := NewTemplateSigner(cert, otherKey)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match")
}

// TestNewTemplateSignerAcceptsTheMatchingPair keeps the guard from rejecting a
// key-pair that does belong together.
func TestNewTemplateSignerAcceptsTheMatchingPair(t *testing.T) {
	cert, key := readTestSigningPair(t)

	templateSigner, err := NewTemplateSigner(cert, key)
	require.NoError(t, err)
	require.NotNil(t, templateSigner)
}

// TestSignatureFromAMismatchedKeyDoesNotVerify is the failure the guard above
// prevents: a signature written with a key that does not belong to the
// certificate never verifies, so every template it touched reads as unsigned.
func TestSignatureFromAMismatchedKeyDoesNotVerify(t *testing.T) {
	cert, _ := readTestSigningPair(t)
	otherKey := newForeignPrivateKey(t)

	handler := &KeyHandler{UserCert: cert, PrivateKey: otherKey}
	require.NoError(t, handler.ParseUserCert())
	require.NoError(t, handler.ParsePrivateKey())

	mismatched := &TemplateSigner{handler: handler}
	verifier, err := NewTemplateSigVerifier(cert)
	require.NoError(t, err)

	templateContent := []byte("id: key-pair-test\ninfo:\n  name: Key pair test\n  author: pdteam\n  severity: info\n")

	signature, err := mismatched.Sign(templateContent, &mockSignableTemplate{})
	require.NoError(t, err)

	signed := append(append([]byte{}, templateContent...), []byte("\n"+signature)...)

	verified, err := verifier.Verify(signed, &mockSignableTemplate{})
	require.NoError(t, err)
	require.False(t, verified, "a signature from a key that does not match the certificate verified")
}

// TestValidateKeyPairFailsClosedBeforeParsing keeps a handler whose certificate
// and key were never parsed from reading as a matching key-pair: the check reads
// the parsed fields, so it has to refuse before it compares them.
func TestValidateKeyPairFailsClosedBeforeParsing(t *testing.T) {
	cert, key := readTestSigningPair(t)
	handler := &KeyHandler{UserCert: cert, PrivateKey: key}
	require.ErrorContains(t, handler.ValidateKeyPair(), "must be parsed")
}
