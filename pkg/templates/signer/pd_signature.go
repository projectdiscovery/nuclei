package signer

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
)

// SignaturePatternV2 starts the line that holds the signature made with the
// current ProjectDiscovery key. Releases that only know SignaturePattern read
// that line as a comment.
const SignaturePatternV2 = "# digest-v2: "

var (
	// pdSignatureTail is all that may follow the signed content: the v2 line
	// and, for older releases, one line signed with the retired key.
	pdSignatureTail = regexp.MustCompile(`^# digest-v2: ([0-9a-f]+):[0-9a-f]{32}(?:\r?\n# digest: [0-9a-f]+:[0-9a-f]{32})?\s*$`)

	// legacySignatureTail is all that may follow the content of a template that
	// was released before the key change.
	legacySignatureTail = regexp.MustCompile(`^# digest: [0-9a-f]+(?::[0-9a-f]{32})?\s*$`)

	// signatureLine matches any signature line, old or current.
	signatureLine = regexp.MustCompile(`(?m)^# digest(?:-v2)?: [0-9a-f]+(?::([0-9a-f]{32}))?[ \t\r]*$`)

	// signatureLineV2 matches a current ProjectDiscovery signature line.
	signatureLineV2 = regexp.MustCompile(`(?m)^# digest-v2: [0-9a-f]+(?::[0-9a-f]{32})?[ \t\r]*$`)

	// trailingSignatures matches the signature lines that end a template.
	trailingSignatures = regexp.MustCompile(`(?:(?:^|\n)# digest(?:-v2)?: [0-9a-f]+(?::[0-9a-f]{32})?[ \t\r]*)+\s*$`)

	errRetiredKey = errors.New("the retired ProjectDiscovery signing key is not trusted")
	errResign     = errors.New("re-signing executable templates signed by someone else is not allowed for security reasons")
)

// retiredKeyFingerprint is the SHA-256 of the public key that signed official
// templates from v3.0.0 to v3.11.1. Nothing it signs is trusted anymore.
var retiredKeyFingerprint = "4926fac46dab8294b0dbe6f479fa161c647e38b00c76821a104f8a3ae64288b8"

// retiredKeyFragment is the user fragment of the retired key. CI may replace such
// a signature, as it did when that key was in use.
const retiredKeyFragment = "922c64590222798bb761d5b6d8e72950"

// legacyDigests holds the SHA-256 of official templates released before the key
// change, 32 bytes each and sorted. It keeps pinned and offline template folders
// working without trusting the retired key.
//
//go:embed legacy_digests.bin
var legacyDigests []byte

// IsProjectDiscovery reports whether t holds the built-in certificate.
func (t *TemplateSigner) IsProjectDiscovery() bool {
	// Compare the decoded certificates: a CI secret can differ in whitespace.
	own, _ := pem.Decode(t.handler.UserCert)
	builtIn, _ := pem.Decode(keys.NucleiCert)

	return own != nil && builtIn != nil && bytes.Equal(own.Bytes, builtIn.Bytes)
}

// ContentToSign returns the part of a template that the signature line follows.
func (t *TemplateSigner) ContentToSign(data []byte) []byte {
	if !t.IsProjectDiscovery() {
		_, content := ExtractSignatureAndContent(data)
		return content
	}

	data = bytes.TrimSpace(data)
	if loc := trailingSignatures.FindIndex(data); loc != nil {
		data = data[:loc[0]]
	}

	return bytes.TrimSpace(data)
}

// signProjectDiscovery signs an official template with a v2 signature line.
func (t *TemplateSigner) signProjectDiscovery(data []byte, tmpl SignableTemplate) (string, error) {
	javascriptTemplate, ok := tmpl.(javascriptSignableTemplate)
	if tmpl.HasCodeProtocol() || (ok && javascriptTemplate.HasJavascriptRequest()) {
		fragment, err := t.userFragment()
		if err != nil {
			return "", err
		}

		for _, match := range signatureLine.FindAllSubmatch(data, -1) {
			if existing := string(match[1]); existing != fragment && existing != retiredKeyFragment {
				return "", errResign
			}
		}
	}

	buff, err := templateContentWithImports(normalizeTemplateContentForSignature(t.ContentToSign(data)), tmpl)
	if err != nil {
		return "", err
	}

	signature, err := t.sign(buff.Bytes())
	if err != nil {
		return "", err
	}

	return SignaturePatternV2 + strings.TrimPrefix(signature, SignaturePattern), nil
}

func (t *TemplateSigner) isRetired() bool {
	fingerprint := t.Fingerprint()
	return hex.EncodeToString(fingerprint[:]) == retiredKeyFingerprint
}

// verifyProjectDiscovery verifies an official template: by its v2 signature or,
// when it has none, by the list of templates released before the key change.
func (t *TemplateSigner) verifyProjectDiscovery(data []byte, tmpl SignableTemplate) (bool, error) {
	if idx := bytes.LastIndex(data, []byte("\n"+SignaturePatternV2)); idx != -1 {
		match := pdSignatureTail.FindSubmatch(data[idx+1:])
		if match == nil {
			return false, errors.New("unexpected content after the template signature")
		}

		digest, err := hex.DecodeString(string(match[1]))
		if err != nil {
			return false, err
		}

		content := normalizeTemplateContentForSignature(bytes.TrimSpace(data[:idx]))

		buff, err := templateContentWithImports(content, tmpl)
		if err != nil {
			return false, err
		}

		return t.verify(buff.Bytes(), digest)
	}

	idx := bytes.LastIndex(data, []byte("\n"+SignaturePattern))
	if idx == -1 {
		return false, errors.New("no signature found")
	}

	if !legacySignatureTail.Match(data[idx+1:]) {
		return false, errors.New("unexpected content after the template signature")
	}

	// The list covers the template file only, so it can't vouch for other files.
	if len(tmpl.GetFileImports()) > 0 {
		return false, errors.New("template with file imports has no current signature")
	}

	content := normalizeTemplateContentForSignature(bytes.TrimSpace(data[:idx]))

	return isLegacyDigest(sha256.Sum256(content)), nil
}

func isLegacyDigest(sum [sha256.Size]byte) bool {
	low, high := 0, len(legacyDigests)/sha256.Size
	for low < high {
		middle := (low + high) / 2
		switch bytes.Compare(legacyDigests[middle*sha256.Size:(middle+1)*sha256.Size], sum[:]) {
		case 0:
			return true
		case -1:
			low = middle + 1
		default:
			high = middle
		}
	}

	return false
}
