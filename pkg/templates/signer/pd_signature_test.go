package signer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/stretchr/testify/require"
)

const pdTestTemplate = "id: official\n\ninfo:\n  name: Official\n  author: pdteam\n  severity: info"

// retiredLine has the form of a signature line made with the retired key. The
// verifier never reads its value, so tests don't need that key.
var retiredLine = SignaturePattern + "4a0a00473045:" + strings.Repeat("a", 32)

// usePDTestKey makes the CI test certificate the built-in one and lists the
// given contents as templates released before the key change.
func usePDTestKey(t *testing.T, legacy ...string) *TemplateSigner {
	t.Helper()

	cert, err := os.ReadFile(testCertFile)
	require.NoError(t, err)

	sums := make([][]byte, 0, len(legacy))
	for _, content := range legacy {
		sum := sha256.Sum256([]byte(content))
		sums = append(sums, sum[:])
	}
	sort.Slice(sums, func(i, j int) bool { return bytes.Compare(sums[i], sums[j]) < 0 })

	oldCert, oldDigests := keys.NucleiCert, legacyDigests
	keys.NucleiCert, legacyDigests = cert, bytes.Join(sums, nil)
	t.Cleanup(func() { keys.NucleiCert, legacyDigests = oldCert, oldDigests })

	verifier, err := NewTemplateSigVerifier(cert)
	require.NoError(t, err)

	return verifier
}

// v2Line signs content directly, independent of Sign.
func v2Line(t *testing.T, content string) string {
	t.Helper()

	signature, err := signer.sign([]byte(content))
	require.NoError(t, err)

	return strings.Replace(signature, SignaturePattern, SignaturePatternV2, 1)
}

func TestProjectDiscoverySignature(t *testing.T) {
	verifier := usePDTestKey(t)
	v2 := v2Line(t, pdTestTemplate)
	signed := pdTestTemplate + "\n" + v2
	both := signed + "\n" + retiredLine
	plain := strings.Replace(v2, SignaturePatternV2, SignaturePattern, 1)
	extra := "\ncode:\n  - engine: [sh]\n    source: id"

	tests := []struct {
		name string
		data string
		want bool
	}{
		{"both signatures", both, true},
		{"current signature only", signed, true},
		{"trailing newline", both + "\n", true},
		{"windows line endings", strings.ReplaceAll(both, "\n", "\r\n"), true},
		{"changed content", strings.Replace(both, "Official", "Changed", 1), false},
		{"retired signature only", pdTestTemplate + "\n" + retiredLine, false},
		{"no signature", pdTestTemplate, false},
		{"current key on the old line", pdTestTemplate + "\n" + plain, false},
		{"content added before the signature", pdTestTemplate + extra + "\n" + v2 + "\n" + retiredLine, false},
		{"content added after the current signature", signed + extra + "\n" + retiredLine, false},
		{"content added after both signatures", both + extra, false},
		{"content added on the retired line", both + " " + extra, false},
		{"content added and the signature repeated", signed + extra + "\n" + v2 + "\n" + retiredLine, false},
		{"two retired lines", both + "\n" + retiredLine, false},
		{"current signature line malformed", pdTestTemplate + "\n" + SignaturePatternV2 + "zz\n" + retiredLine, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verified, _ := verifier.Verify([]byte(tt.data), &mockSignableTemplate{})
			require.Equal(t, tt.want, verified)
		})
	}
}

func TestProjectDiscoverySignatureCoversImports(t *testing.T) {
	verifier := usePDTestKey(t, pdTestTemplate)
	tmpl := &snapshotSignableTemplate{imports: []string{"flow.js"}, importContents: [][]byte{[]byte("http(1)")}, captured: true}
	signed := []byte(pdTestTemplate + "\n" + v2Line(t, pdTestTemplate+"\nhttp(1)"))

	verified, err := verifier.Verify(signed, tmpl)
	require.NoError(t, err)
	require.True(t, verified)

	tmpl.importContents = [][]byte{[]byte("http(2)")}
	verified, err = verifier.Verify(signed, tmpl)
	require.NoError(t, err)
	require.False(t, verified)

	// A listed template can't bring a file that nobody signed.
	verified, err = verifier.Verify([]byte(pdTestTemplate+"\n"+retiredLine), tmpl)
	require.Error(t, err)
	require.False(t, verified)
}

func TestTemplatesReleasedBeforeKeyChange(t *testing.T) {
	// One official template has an indented signature line in its body.
	quoted := pdTestTemplate + "\n  description: |\n    # digest: 4a0a00473045:" + strings.Repeat("b", 32) + "\n  tags: cve"
	verifier := usePDTestKey(t, pdTestTemplate, quoted, "id: another")
	old := pdTestTemplate + "\n" + retiredLine
	extra := "\ncode:\n  - engine: [sh]\n    source: id"

	tests := []struct {
		name string
		data string
		want bool
	}{
		{"listed", old, true},
		{"listed, windows line endings", strings.ReplaceAll(old, "\n", "\r\n"), true},
		{"listed, signature line in the body", quoted + "\n" + retiredLine, true},
		{"listed, without a fragment", pdTestTemplate + "\n" + SignaturePattern + "4a0a00473045", true},
		{"not listed", "id: forged\n" + retiredLine, false},
		{"changed content", strings.Replace(old, "Official", "Changed", 1), false},
		{"content added before the signature", pdTestTemplate + extra + "\n" + retiredLine, false},
		{"content added after the signature", old + extra, false},
		{"content added on the signature line", old + " " + extra, false},
		{"content hidden behind a carriage return", old + "\rcode: x", false},
		{"signature value replaced by content", pdTestTemplate + "\n" + SignaturePattern + "x" + extra, false},
		{"signature in the middle of a line", pdTestTemplate + " " + retiredLine, false},
		{"listed content under a bad current signature", pdTestTemplate + "\n" + SignaturePatternV2 + "00:" + strings.Repeat("a", 32) + "\n" + retiredLine, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verified, _ := verifier.Verify([]byte(tt.data), &mockSignableTemplate{})
			require.Equal(t, tt.want, verified)
		})
	}
}

// A user's own certificate keeps the single signature line, also on a copy of an
// official template.
func TestUserSignatureIsUnchanged(t *testing.T) {
	usePDTestKey(t)
	official := pdTestTemplate + "\n" + v2Line(t, pdTestTemplate) + "\n" + retiredLine

	keys.NucleiCert = []byte("another certificate") // the CI key is now a user's key
	for _, content := range []string{pdTestTemplate, strings.Replace(official, "Official", "Mine", 1)} {
		signature, err := signer.Sign([]byte(content), &mockSignableTemplate{})
		require.NoError(t, err)

		_, body := ExtractSignatureAndContent([]byte(content))
		verified, err := signer.Verify([]byte(string(body)+"\n"+signature), &mockSignableTemplate{})
		require.NoError(t, err)
		require.True(t, verified)
	}
}

// A user can't put their own signature on executable code that we signed.
func TestUserCannotResignOfficialExecutable(t *testing.T) {
	usePDTestKey(t)
	official := pdTestTemplate + "\n" + v2Line(t, pdTestTemplate)
	edited := strings.Replace(official, "Official", "Changed", 1)

	keys.NucleiCert = []byte("another certificate") // the CI key is now a user's key
	for name, data := range map[string]string{
		"current signature": edited,
		"both signatures":   edited + "\n" + retiredLine,
		"windows endings":   strings.ReplaceAll(edited, "\n", "\r\n") + "\r\n",
		"text added after":  edited + "\n  tags: cve",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := signer.Sign([]byte(data), &mockSignableTemplate{hasCode: true})
			require.Error(t, err)
			_, err = signer.Sign([]byte(data), &mockSignableTemplate{hasJavascript: true})
			require.Error(t, err)
		})
	}

	// Without our signature line it is the user's own template.
	_, err := signer.Sign([]byte(strings.Replace(pdTestTemplate, "Official", "Changed", 1)), &mockSignableTemplate{hasCode: true})
	require.NoError(t, err)
}

// The retired certificate stays refused when someone adds it as their own.
func TestRetiredKeyIsNeverTrusted(t *testing.T) {
	signature, err := signer.Sign([]byte(pdTestTemplate), &mockSignableTemplate{})
	require.NoError(t, err)
	signed := []byte(pdTestTemplate + "\n" + signature)

	verified, err := signer.Verify(signed, &mockSignableTemplate{})
	require.NoError(t, err)
	require.True(t, verified)

	oldFingerprint, fingerprint := retiredKeyFingerprint, signer.Fingerprint()
	t.Cleanup(func() { retiredKeyFingerprint = oldFingerprint })
	retiredKeyFingerprint = hex.EncodeToString(fingerprint[:])

	verified, err = signer.Verify(signed, &mockSignableTemplate{})
	require.ErrorIs(t, err, errRetiredKey)
	require.False(t, verified)
}

func TestSignWithProjectDiscoveryKey(t *testing.T) {
	verifier := usePDTestKey(t)
	own := v2Line(t, "id: older version")
	retired := SignaturePattern + "4a0a00473045:" + retiredKeyFragment
	foreign := SignaturePattern + "4a0a00473045:" + strings.Repeat("c", 32)
	executable := &mockSignableTemplate{hasCode: true}
	javascript := &mockSignableTemplate{hasJavascript: true}

	tests := []struct {
		name string
		tail string
		tmpl SignableTemplate
		err  error
	}{
		{"unsigned", "", &mockSignableTemplate{}, nil},
		{"unsigned code", "", executable, nil},
		{"edited after the retired signature", "\n" + retired, executable, nil},
		{"edited after the current signature", "\n" + own, javascript, nil},
		{"edited after both signatures", "\n" + own + "\n" + retired + "\n", executable, nil},
		{"windows line endings", "\r\n" + own + "\r\n" + retired + "\r\n", executable, nil},
		{"signed by someone else", "\n" + foreign, &mockSignableTemplate{}, nil},
		{"code signed by someone else", "\n" + foreign, executable, errResign},
		{"javascript signed by someone else", "\n" + foreign, javascript, errResign},
		{"foreign signature under ours", "\n" + foreign + "\n" + own, executable, errResign},
		{"signature without a fragment", "\n" + SignaturePattern + "4a0a00473045", executable, errResign},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := []byte(pdTestTemplate + tt.tail)
			signature, err := signer.Sign(data, tt.tmpl)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(signature, SignaturePatternV2))
			require.Equal(t, pdTestTemplate, string(signer.ContentToSign(data)))

			verified, err := verifier.Verify([]byte(pdTestTemplate+"\n"+signature), tt.tmpl)
			require.NoError(t, err)
			require.True(t, verified)
		})
	}
}

// Text that follows an old signature is kept and signed, never dropped.
func TestContentToSignKeepsTextAfterSignature(t *testing.T) {
	usePDTestKey(t)
	data := pdTestTemplate + "\n" + retiredLine + "\n  tags: cve"
	require.Equal(t, data, string(signer.ContentToSign([]byte(data))))
}

// The certificate comes from a CI secret, which can lose or gain whitespace.
func TestProjectDiscoveryCertificateWhitespace(t *testing.T) {
	usePDTestKey(t)
	// A Windows checkout already has CRLF line endings.
	cert := strings.ReplaceAll(strings.TrimSpace(string(keys.NucleiCert)), "\r\n", "\n")
	cert = strings.ReplaceAll(cert, "\n", "\r\n")
	verifier, err := NewTemplateSigVerifier([]byte(cert + "\r\n\r\n"))
	require.NoError(t, err)
	require.True(t, verifier.IsProjectDiscovery())
}

func TestRetiredKeyCannotSign(t *testing.T) {
	oldFingerprint, fingerprint := retiredKeyFingerprint, signer.Fingerprint()
	t.Cleanup(func() { retiredKeyFingerprint = oldFingerprint })
	retiredKeyFingerprint = hex.EncodeToString(fingerprint[:])

	_, err := NewTemplateSignerFromFiles(testCertFile, testKeyFile)
	require.ErrorIs(t, err, errRetiredKey)
	_, err = signer.Sign([]byte(pdTestTemplate), &mockSignableTemplate{})
	require.ErrorIs(t, err, errRetiredKey)
}

func TestLegacyDigestList(t *testing.T) {
	require.NotEmpty(t, legacyDigests)
	require.Zero(t, len(legacyDigests)%sha256.Size)

	for i := sha256.Size; i < len(legacyDigests); i += sha256.Size {
		require.Negative(t, bytes.Compare(legacyDigests[i-sha256.Size:i], legacyDigests[i:i+sha256.Size]), "entry %d is out of order", i/sha256.Size)
	}

	for _, offset := range []int{0, len(legacyDigests) / 2 / sha256.Size * sha256.Size, len(legacyDigests) - sha256.Size} {
		require.True(t, isLegacyDigest([sha256.Size]byte(legacyDigests[offset:offset+sha256.Size])))
	}
	require.False(t, isLegacyDigest([sha256.Size]byte{}))
}

// This fails until pkg/keys/nuclei.crt holds the new certificate, so that a
// release can't ship with the retired one.
func TestBuiltInCertificateIsNotRetired(t *testing.T) {
	verifier, err := NewTemplateSigVerifier(keys.NucleiCert)
	require.NoError(t, err)
	require.Equal(t, keys.PDVerifier, verifier.Identifier())

	fingerprint := verifier.Fingerprint()
	require.NotEqual(t, retiredKeyFingerprint, hex.EncodeToString(fingerprint[:]), "pkg/keys/nuclei.crt is still the retired certificate")
}
