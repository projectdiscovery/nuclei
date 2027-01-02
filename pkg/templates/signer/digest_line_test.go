package signer

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A '# digest: ' line inside the template body is content, not a signature:
// only the trailing signature line is extracted, and the body line stays in
// the content that gets signed.
func TestExtractSignatureAndContentIgnoresBodyDigestLine(t *testing.T) {
	body := "id: body-digest\ncode:\n  - engine: [sh]\n    source: |\n      # digest: 4a0a00473045:" + strings.Repeat("b", 32) + "\n      echo hello"
	signature, content := ExtractSignatureAndContent([]byte(body))
	require.Empty(t, signature)
	require.Equal(t, body, string(content))

	signed := body + "\n# digest: 4a0a00473045:" + strings.Repeat("c", 32) + "\n"
	signature, content = ExtractSignatureAndContent([]byte(signed))
	require.Equal(t, "# digest: 4a0a00473045:"+strings.Repeat("c", 32), string(signature))
	require.Equal(t, body, string(content))
}

// An executable template whose script quotes a digest line can be signed, the
// signature covers the whole body, and changing the body after signing is
// still rejected.
func TestSignAndVerifyTemplateWithBodyDigestLine(t *testing.T) {
	data := []byte("id: body-digest\ncode:\n  - engine: [sh]\n    source: |\n      # digest: 4a0a00473045:" + strings.Repeat("b", 32) + "\n      echo hello")
	tmpl := &mockSignableTemplate{hasCode: true}

	// Unsigned: the body line is not a signature.
	verified, err := signer.Verify(data, tmpl)
	require.ErrorContains(t, err, "no signature found")
	require.False(t, verified)

	require.Equal(t, string(data), string(signer.ContentToSign(data)))

	signature, err := signer.Sign(data, tmpl)
	require.NoError(t, err)
	signed := append(append([]byte{}, data...), []byte("\n"+signature)...)

	verified, err = signer.Verify(signed, tmpl)
	require.NoError(t, err)
	require.True(t, verified)

	tampered := []byte(strings.Replace(string(signed), "echo hello", "echo tampered", 1))
	verified, err = signer.Verify(tampered, tmpl)
	require.NoError(t, err)
	require.False(t, verified)
}
