package signer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/boundedread"
	"os"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/utils/errkit"
)

var (
	ErrUnknownAlgorithm = errors.New("unknown algorithm")
	SignaturePattern    = "# digest: "
	SignatureFmt        = SignaturePattern + "%x" + ":%v" // `#digest: <signature>:<fragment>`
)

// ExtractSignatureAndContent extracts the signature (if present) and returns the content without the signature.
//
// A signature is the last line of the file: the marker, the hex-encoded
// signature and, optionally, the fragment that identifies the signer. A line
// that starts with the marker anywhere else belongs to the template body (a
// comment, a script line, a payload) and is content. Treating it as a
// signature would cut the content the signature has to cover, so signing a
// template whose body carries such a line would drop the rest of it.
func ExtractSignatureAndContent(data []byte) (signature, content []byte) {
	trimmed := bytes.TrimSpace(data)
	if line, ok := signatureLine(trimmed); ok {
		return line, bytes.TrimSpace(trimmed[:len(trimmed)-len(line)])
	}
	return nil, bytes.TrimSpace(data)
}

// signatureLine returns the last line of data when it is a signature line.
func signatureLine(data []byte) ([]byte, bool) {
	if idx := bytes.LastIndexByte(data, '\n'); idx != -1 {
		data = data[idx+1:]
	}

	line := bytes.TrimSpace(data)
	payload, found := bytes.CutPrefix(line, []byte(SignaturePattern))
	if !found || !isSignaturePayload(payload) {
		return nil, false
	}

	return line, true
}

// lastSignatureLine returns the fragment named by the last signature line
// anywhere in data, whether or not that line is the final one, and whether such
// a line exists at all. Signing needs it: text appended after a foreign
// signature, on its own line or at the end of the same line, hides that
// signature from the content extraction, and an executable template must not be
// re-signed just because its signature no longer reads as one.
//
// The fragment is read the way the signer writes it, up to any appended text,
// so an appended comment does not hide the signer a signature belongs to.
func lastSignatureLine(data []byte) (string, bool) {
	lines := bytes.Split(data, []byte("\n"))
	for index := len(lines) - 1; index >= 0; index-- {
		line := bytes.TrimSpace(lines[index])
		payload, ok := bytes.CutPrefix(line, []byte(SignaturePattern))
		if !ok {
			continue
		}

		// Text appended to the line is not part of the signature, so the token
		// ends at the first byte the signer never writes: it writes hex digits
		// and ':'. Without this cut a fragmentless signature followed by a
		// space, a tab or a comment decodes as neither and the guard would see
		// no signature at all.
		trimmed := bytes.TrimSpace(payload)
		token := trimmed
		for index, char := range trimmed {
			if !isHexByte(char) && char != ':' {
				token = trimmed[:index]

				break
			}
		}
		encoded, fragment, hasFragment := bytes.Cut(token, []byte(":"))
		if !isGobSignature(encoded) {
			continue
		}
		if !hasFragment {
			return "", true
		}

		return string(fragment), true
	}

	return "", false
}

// isSignaturePayload reports whether payload is what [TemplateSigner.sign]
// writes after the marker: the hex-encoded gob signature and, optionally, ':'
// and the hex fragment that identifies the signer. Older signatures carry no
// fragment.
func isSignaturePayload(payload []byte) bool {
	encoded, fragment, hasFragment := bytes.Cut(payload, []byte(":"))
	if hasFragment && (len(fragment)%2 != 0 || !isHex(fragment)) {
		return false
	}

	return isGobSignature(encoded)
}

// isGobSignature reports whether encoded is the hex-encoded gob signature the
// signer writes, without deciding what may follow it.
func isGobSignature(encoded []byte) bool {
	raw, err := hex.DecodeString(string(encoded))
	if err != nil {
		return false
	}

	var signature []byte
	return gob.NewDecoder(bytes.NewReader(raw)).Decode(&signature) == nil
}

// isHexByte reports whether char is a hex digit, the only kind of byte besides
// ':' that the signer writes into a signature line.
func isHexByte(char byte) bool {
	switch {
	case char >= '0' && char <= '9', char >= 'a' && char <= 'f', char >= 'A' && char <= 'F':
		return true
	default:
		return false
	}
}

func isHex(data []byte) bool {
	for _, char := range data {
		if !isHexByte(char) {
			return false
		}
	}

	return true
}

// TrailingSignature returns the signature when data ends with one: the last
// non-empty line starts with the signature pattern and carries a hex digest with
// an optional fragment. A template can quote the marker text in its own content,
// so a marker anywhere else is not a signature and is reported as none.
func TrailingSignature(data []byte) []byte {
	trimmed := bytes.TrimSpace(data)
	line := trimmed
	if idx := bytes.LastIndexByte(trimmed, '\n'); idx != -1 {
		line = bytes.TrimSpace(trimmed[idx+1:])
	}
	if !bytes.HasPrefix(line, []byte(SignaturePattern)) {
		return nil
	}
	digest := bytes.TrimPrefix(line, []byte(SignaturePattern))
	if idx := bytes.IndexByte(digest, ':'); idx != -1 {
		digest = digest[:idx]
	}
	if len(digest) == 0 {
		return nil
	}
	if _, err := hex.DecodeString(string(digest)); err != nil {
		return nil
	}
	return line
}

// SignableTemplate is a template that can be signed
type SignableTemplate interface {
	// GetFileImports returns a list of files that are imported by the template
	GetFileImports() []string
	// HasCodeProtocol returns true if the template has a code protocol section
	HasCodeProtocol() bool
}

type fileImportContentProvider interface {
	GetFileImportContents() ([][]byte, bool)
}

type javascriptSignableTemplate interface {
	HasJavascriptRequest(...int) bool
}

type TemplateSigner struct {
	sync.Once
	handler     *KeyHandler
	fragment    string
	fragmentErr error
}

// Identifier returns the identifier for the template signer
func (t *TemplateSigner) Identifier() string {
	return t.handler.cert.Subject.CommonName
}

// fragment is optional part of signature that is used to identify the user
// who signed the template via md5 hash of the public key x-coordinate
func (t *TemplateSigner) GetUserFragment() string {
	fragment, _ := t.userFragment()
	return fragment
}

func (t *TemplateSigner) userFragment() (string, error) {
	// wrap with sync.Once to reduce unnecessary md5 hashing
	t.Do(func() {
		t.fragment, t.fragmentErr = publicKeyFragment(t.handler.ecdsaPubKey)
	})
	return t.fragment, t.fragmentErr
}

func publicKeyFragment(publicKey *ecdsa.PublicKey) (string, error) {
	if publicKey == nil {
		return "", nil
	}
	publicKeyBytes, err := publicKey.Bytes()
	if err != nil {
		return "", fmt.Errorf("encode ecdsa public key: %w", err)
	}
	if len(publicKeyBytes) < 3 || publicKeyBytes[0] != 4 || (len(publicKeyBytes)-1)%2 != 0 {
		return "", fmt.Errorf("invalid uncompressed ecdsa public key")
	}
	xCoordinateLength := (len(publicKeyBytes) - 1) / 2
	// Keep the old fragment stable: big.Int.Bytes omitted leading zero bytes.
	xCoordinateBytes := bytes.TrimLeft(publicKeyBytes[1:1+xCoordinateLength], "\x00")
	hashed := md5.Sum(xCoordinateBytes)
	return fmt.Sprintf("%x", hashed), nil
}

// Sign signs the given template with the template signer and returns the signature
func (t *TemplateSigner) Sign(data []byte, tmpl SignableTemplate) (string, error) {
	_, content := ExtractSignatureAndContent(data)
	content = normalizeTemplateContentForSignature(content)

	// Executable templates can only be re-signed by the current signer.
	hasJavascript := false
	if javascriptTemplate, ok := tmpl.(javascriptSignableTemplate); ok {
		hasJavascript = javascriptTemplate.HasJavascriptRequest()
	}

	if tmpl.HasCodeProtocol() || hasJavascript {
		if fragment, found := lastSignatureLine(data); found {
			// A signature without a fragment cannot be attributed, so it is
			// treated as somebody else's.
			if fragment == "" {
				return "", errkit.New("re-signing executable templates are not allowed for security reasons.")
			}

			own, err := t.userFragment()
			if err != nil {
				return "", err
			}

			if fragment != own {
				return "", errkit.New("re-signing executable templates are not allowed for security reasons.")
			}
		}
	}

	buff, err := templateContentWithImports(content, tmpl)
	if err != nil {
		return "", err
	}

	signatureData, err := t.sign(buff.Bytes())
	if err != nil {
		return "", err
	}

	return signatureData, nil
}

// Signs given data with the template signer
// Note: this should not be used for signing templates as file references
// in templates are not processed use template.SignTemplate() instead
func (t *TemplateSigner) sign(data []byte) (string, error) {
	dataHash := sha256.Sum256(data)

	ecdsaSignature, err := ecdsa.SignASN1(rand.Reader, t.handler.ecdsaKey, dataHash[:])
	if err != nil {
		return "", err
	}

	var signatureData bytes.Buffer
	if err := gob.NewEncoder(&signatureData).Encode(ecdsaSignature); err != nil {
		return "", err
	}

	fragment, err := t.userFragment()
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(SignatureFmt, signatureData.Bytes(), fragment), nil
}

// Verify verifies the given template with the template signer
func (t *TemplateSigner) Verify(data []byte, tmpl SignableTemplate) (bool, error) {
	signature, content := ExtractSignatureAndContent(data)
	if len(signature) == 0 {
		return false, errors.New("no signature found")
	}

	if !bytes.HasPrefix(signature, []byte(SignaturePattern)) {
		return false, errors.New("signature must be at the end of the template")
	}

	digestData := bytes.TrimSpace(bytes.TrimPrefix(signature, []byte(SignaturePattern)))

	fragment, err := t.userFragment()
	if err != nil {
		return false, err
	}

	// remove fragment from digest as it is used for re-signing purposes only
	digestString := strings.TrimSuffix(string(digestData), ":"+fragment)

	digest, err := hex.DecodeString(digestString)
	if err != nil {
		return false, err
	}

	content = normalizeTemplateContentForSignature(content)

	buff, err := templateContentWithImports(content, tmpl)
	if err != nil {
		return false, err
	}

	return t.verify(buff.Bytes(), digest)
}

func templateContentWithImports(content []byte, tmpl SignableTemplate) (*bytes.Buffer, error) {
	buff := bytes.NewBuffer(content)
	imports := tmpl.GetFileImports()

	if provider, ok := tmpl.(fileImportContentProvider); ok {
		if importedContents, captured := provider.GetFileImportContents(); captured {
			if len(importedContents) != len(imports) {
				return nil, fmt.Errorf("imported-file content count does not match imported-file path count")
			}

			for _, importedContent := range importedContents {
				buff.WriteRune('\n')
				buff.Write(importedContent)
			}

			return buff, nil
		}
	}

	for _, file := range imports {
		bin, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}

		buff.WriteRune('\n')
		buff.Write(bin)
	}

	return buff, nil
}

// Fingerprint returns the SHA-256 fingerprint of the signer's public key.
func (t *TemplateSigner) Fingerprint() [sha256.Size]byte {
	if t == nil || t.handler == nil || t.handler.cert == nil {
		return [sha256.Size]byte{}
	}

	return sha256.Sum256(t.handler.cert.RawSubjectPublicKeyInfo)
}

func normalizeTemplateContentForSignature(content []byte) []byte {
	return bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n"))
}

// Verify verifies the given data with the template signer
// Note: this should not be used for verifying templates as file references
// in templates are not processed
func (t *TemplateSigner) verify(data, signatureData []byte) (bool, error) {
	dataHash := sha256.Sum256(data)

	var signature []byte
	if err := gob.NewDecoder(bytes.NewReader(signatureData)).Decode(&signature); err != nil {
		return false, err
	}

	return ecdsa.VerifyASN1(t.handler.ecdsaPubKey, dataHash[:], signature), nil
}

// NewTemplateSigner creates a new signer for signing templates
func NewTemplateSigner(cert, privateKey []byte) (*TemplateSigner, error) {
	handler := &KeyHandler{}

	var err error

	if cert != nil || privateKey != nil {
		handler.UserCert = cert
		handler.PrivateKey = privateKey
	} else {
		err = readKeyFiles(handler, config.DefaultConfig.GetKeysDir())
	}

	if err != nil && !SkipGeneratingKeys && !shouldRegenerateKeys(err) {
		// an oversized key or cert file is not a missing one: never replace it
		return nil, err
	}

	if err != nil && !SkipGeneratingKeys {
		if err != ErrNoCertificate && err != ErrNoPrivateKey {
			gologger.Info().Msgf("Invalid user cert found : %s\n", err)
		}

		// generating new keys
		handler.GenerateKeyPair()
		if err := handler.SaveToDisk(config.DefaultConfig.GetKeysDir()); err != nil {
			gologger.Fatal().Msgf("could not save generated keys to disk: %s\n", err)
		}

		// do not continue further let user re-run the command
		os.Exit(0)
	} else if err != nil && SkipGeneratingKeys {
		return nil, err
	}

	if err := handler.ParseUserCert(); err != nil {
		return nil, err
	}

	if err := handler.ParsePrivateKey(); err != nil {
		return nil, err
	}

	// A signer whose key does not belong to its certificate signs with one key
	// and is verified with the other, so every signature it writes fails to
	// verify while the signing itself reports success.
	if err := handler.ValidateKeyPair(); err != nil {
		return nil, err
	}

	return &TemplateSigner{
		handler: handler,
	}, nil
}

// NewTemplateSignerFromFiles creates a new signer for signing templates
func NewTemplateSignerFromFiles(cert, privKey string) (*TemplateSigner, error) {
	certData, err := boundedread.ReadFile(cert, boundedread.MaxKeyFileSize)
	if err != nil {
		return nil, err
	}

	privKeyData, err := boundedread.ReadFile(privKey, boundedread.MaxKeyFileSize)
	if err != nil {
		return nil, err
	}

	return NewTemplateSigner(certData, privKeyData)
}

// NewTemplateSigVerifier creates a new signer for verifying templates
func NewTemplateSigVerifier(cert []byte) (*TemplateSigner, error) {
	handler := &KeyHandler{}
	if cert != nil {
		handler.UserCert = cert
	} else {
		if err := handler.ReadCert(CertEnvVarName, config.DefaultConfig.GetKeysDir()); err != nil {
			return nil, err
		}
	}

	if err := handler.ParseUserCert(); err != nil {
		return nil, err
	}

	return &TemplateSigner{
		handler: handler,
	}, nil
}

// shouldRegenerateKeys reports whether a failure to read the user key pair
// should lead to generating new keys. An oversized file exists on disk, so
// generating keys would overwrite it.
// readKeyFiles reads the certificate and the private key. Both files are
// always checked, so an oversized private key is reported even when the
// certificate is missing and is never overwritten by key regeneration.
func readKeyFiles(handler *KeyHandler, dir string) error {
	err := handler.ReadCert(CertEnvVarName, dir)
	keyErr := handler.ReadPrivateKey(PrivateKeyEnvName, dir)
	if err == nil || !shouldRegenerateKeys(keyErr) {
		return keyErr
	}
	return err
}

func shouldRegenerateKeys(err error) bool {
	return !errors.Is(err, boundedread.ErrTooLarge)
}
