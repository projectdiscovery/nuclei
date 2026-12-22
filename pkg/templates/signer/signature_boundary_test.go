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

// A comment appended after a foreign signature hides that signature from the
// content extraction. Signing still has to refuse: otherwise appending a line
// would be enough to take over an executable template somebody else signed.
func TestSignRejectsResigningWithATrailingComment(t *testing.T) {
	tmpl := &mockSignableTemplate{hasJavascript: true}
	templateData := []byte("id: javascript-template")

	foreignSignature, err := foreignSigner(t).Sign(templateData, tmpl)
	require.NoError(t, err)

	signed := templateData
	signed = append(signed, []byte("\n"+foreignSignature)...)
	signed = append(signed, []byte("\n# extra comment")...)

	signature, content := ExtractSignatureAndContent(signed)
	require.Empty(t, signature, "a signature that is no longer the last line is not the signature")
	require.Contains(t, string(content), "# extra comment")

	_, err = signer.Sign(signed, tmpl)
	require.ErrorContains(t, err, "re-signing executable templates are not allowed")
}

// The same bypass with the comment appended to the signature line itself: the
// fragment is still the foreign signer's, so signing has to refuse.
func TestSignRejectsResigningWithATrailingSameLineComment(t *testing.T) {
	tmpl := &mockSignableTemplate{hasJavascript: true}
	templateData := []byte("id: javascript-template")

	foreignSignature, err := foreignSigner(t).Sign(templateData, tmpl)
	require.NoError(t, err)

	signed := templateData
	signed = append(signed, []byte("\n"+foreignSignature+" # extra comment")...)

	signature, _ := ExtractSignatureAndContent(signed)
	require.Empty(t, signature, "an appended comment keeps the line out of the content extraction")

	_, err = signer.Sign(signed, tmpl)
	require.ErrorContains(t, err, "re-signing executable templates are not allowed")
}

// The legacy fragmentless form, with a comment appended to the signature line.
// Without a colon the whole remainder of the line is the encoded token, so a
// comment makes it undecodable unless the token is separated from the suffix
// first. Signing still has to refuse: the fragment is a foreign signer's.
func TestSignRejectsResigningWithAFragmentlessSignatureAndASameLineComment(t *testing.T) {
	tmpl := &mockSignableTemplate{hasJavascript: true}
	templateData := []byte("id: javascript-template")

	foreignSignature, err := foreignSigner(t).Sign(templateData, tmpl)
	require.NoError(t, err)
	// The legacy form carries no fragment: the pattern, then the gob hex alone.
	payload, ok := strings.CutPrefix(foreignSignature, "# digest: ")
	require.True(t, ok, "the signature starts with the pattern")
	encoded, fragment, hasFragment := strings.Cut(payload, ":")
	require.True(t, hasFragment, "the current form carries a fragment")
	require.NotEmpty(t, fragment)
	legacy := "# digest: " + encoded

	// Whatever separates the signature from the appended text, the token ends
	// where the signer's own bytes end, so none of these hides the signature.
	for _, suffix := range []string{" # extra comment", "\t# extra comment", "#note"} {
		signed := templateData
		signed = append(signed, []byte("\n"+legacy+suffix)...)

		signature, _ := ExtractSignatureAndContent(signed)
		require.Empty(t, signature, "an appended comment keeps the line out of the content extraction")

		_, err = signer.Sign(signed, tmpl)
		require.ErrorContains(t, err, "re-signing executable templates are not allowed", "suffix %q", suffix)
	}
}
