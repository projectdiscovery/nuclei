package signer

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const digestInBodyTemplate = `id: digest-in-body

info:
  name: Digest In Body
  author: pdteam
  severity: info

code:
  - engine:
      - sh
      - -c
    source: |
      # digest: this line is part of the script, not a signature
      echo hello
      echo world
`

func TestExtractSignatureAndContentKeepsBodyMarkerLine(t *testing.T) {
	signature, content := ExtractSignatureAndContent([]byte(digestInBodyTemplate))

	require.Empty(t, signature, "a body line that starts with the marker is not a signature")
	require.Equal(t, strings.TrimSpace(digestInBodyTemplate), string(content),
		"the whole template is content when nothing is signed")
}

func TestSignKeepsBodyMarkerLine(t *testing.T) {
	templateSigner, err := NewTemplateSignerFromFiles(testCertFile, testKeyFile)
	require.NoError(t, err)

	signature, err := templateSigner.Sign([]byte(digestInBodyTemplate), &mockSignableTemplate{hasCode: true})
	require.NoError(t, err)

	signed := digestInBodyTemplate + "\n" + signature
	gotSignature, gotContent := ExtractSignatureAndContent([]byte(signed))
	require.Equal(t, signature, string(gotSignature))
	require.Equal(t, strings.TrimSpace(digestInBodyTemplate), string(gotContent),
		"signing must not drop the rest of the template")

	verified, err := templateSigner.Verify([]byte(signed), &mockSignableTemplate{hasCode: true})
	require.NoError(t, err)
	require.True(t, verified)
}
