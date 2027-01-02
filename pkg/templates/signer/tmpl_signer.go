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

// ExtractSignatureAndContent extracts the signature (if present) and returns
// the content without the signature. Only a signature line at the end of the
// template counts: a '# digest: ' line in the body, such as a shell comment
// in a code source, is content and stays in the signed bytes.
func ExtractSignatureAndContent(data []byte) (signature, content []byte) {
	trimmed := bytes.TrimSpace(data)
	line := trimmed
	if idx := bytes.LastIndexByte(trimmed, '\n'); idx != -1 {
		line = bytes.TrimSpace(trimmed[idx+1:])
		if bytes.HasPrefix(line, []byte(SignaturePattern)) {
			return line, bytes.TrimSpace(trimmed[:idx])
		}
		return nil, trimmed
	}
	if bytes.HasPrefix(line, []byte(SignaturePattern)) {
		return line, nil
	}
	return nil, trimmed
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
	digest, found := bytes.CutPrefix(line, []byte(SignaturePatternV2))
	if !found {
		digest, found = bytes.CutPrefix(line, []byte(SignaturePattern))
	}
	if !found {
		return nil
	}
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
	if t.isRetired() {
		return "", errRetiredKey
	}

	if t.IsProjectDiscovery() {
		return t.signProjectDiscovery(data, tmpl)
	}

	existingSignature, content := ExtractSignatureAndContent(data)
	content = normalizeTemplateContentForSignature(content)

	// Executable templates can only be re-signed by the current signer.
	hasJavascript := false
	if javascriptTemplate, ok := tmpl.(javascriptSignableTemplate); ok {
		hasJavascript = javascriptTemplate.HasJavascriptRequest()
	}

	if tmpl.HasCodeProtocol() || hasJavascript {
		// Only ProjectDiscovery writes v2 signatures.
		if signatureLineV2.Match(data) {
			return "", errResign
		}

		if len(existingSignature) > 0 {
			arr := strings.SplitN(string(existingSignature), ":", 3)
			if len(arr) == 2 {
				// signature has no fragment
				return "", errkit.New("re-signing executable templates are not allowed for security reasons.")
			}

			if len(arr) == 3 {
				// signature has fragment verify if it is equal to current fragment
				fragment, err := t.userFragment()
				if err != nil {
					return "", err
				}

				if fragment != arr[2] {
					return "", errkit.New("re-signing executable templates are not allowed for security reasons.")
				}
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
	if t.isRetired() {
		return false, errRetiredKey
	}

	if t.IsProjectDiscovery() {
		return t.verifyProjectDiscovery(data, tmpl)
	}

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

	templateSigner := &TemplateSigner{
		handler: handler,
	}
	if templateSigner.isRetired() {
		return nil, errRetiredKey
	}

	return templateSigner, nil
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
