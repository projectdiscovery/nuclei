package crypto

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // legacy protocols (NTLM, Kerberos, SNMP) need DES
	"crypto/rc4" //nolint:gosec // legacy protocols (RDP, NTLM, Kerberos) need RC4
	"errors"
	"fmt"
	"strings"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"golang.org/x/crypto/chacha20poly1305"
)

const supportedCiphers = "aes-ecb, aes-cbc, aes-ctr, aes-cfb, aes-cfb8, aes-ofb, des-ecb, des-cbc, 3des-ecb, 3des-cbc or rc4"

type (
	// Cipher encrypts or decrypts data across several calls, keeping the
	// keystream or CBC chaining state between them, as protocols that
	// encrypt packet after packet (SSH, RDP) need. Create one with
	// NewEncryptor or NewDecryptor.
	// @example
	// ```javascript
	// const crypto = require('nuclei/crypto');
	// const enc = crypto.NewEncryptor('aes-ctr', key, iv);
	// const first = enc.Update(packet1);
	// const second = enc.Update(packet2); // continues the keystream
	// ```
	Cipher struct {
		stream    cipher.Stream
		block     cipher.BlockMode
		blockSize int
	}
)

// cipherSpec is a parsed algorithm name such as "aes-cbc" or "aes-256-ctr".
type cipherSpec struct {
	family  string // aes, des, 3des, rc4
	mode    string // ecb, cbc, ctr, cfb, cfb8, ofb, stream
	keySize int    // required key size when the name carries one (aes-128-cbc)
}

func parseCipher(algorithm string) (cipherSpec, error) {
	name := strings.ToLower(strings.TrimSpace(algorithm))
	if name == "rc4" || name == "arcfour" {
		return cipherSpec{family: "rc4", mode: "stream"}, nil
	}
	parts := strings.Split(name, "-")
	spec := cipherSpec{}
	switch parts[0] {
	case "aes":
		spec.family = "aes"
		if len(parts) == 3 {
			switch parts[1] {
			case "128":
				spec.keySize = 16
			case "192":
				spec.keySize = 24
			case "256":
				spec.keySize = 32
			default:
				return spec, fmt.Errorf("unsupported cipher %q (expected %s)", algorithm, supportedCiphers)
			}
			parts = []string{parts[0], parts[2]}
		}
	case "des":
		spec.family = "des"
		if len(parts) == 3 && parts[1] == "ede3" { // openssl name des-ede3-cbc
			spec.family = "3des"
			parts = []string{parts[0], parts[2]}
		}
	case "3des", "tripledes", "des3":
		spec.family = "3des"
	default:
		return spec, fmt.Errorf("unsupported cipher %q (expected %s)", algorithm, supportedCiphers)
	}
	if len(parts) != 2 {
		return spec, fmt.Errorf("unsupported cipher %q (expected %s)", algorithm, supportedCiphers)
	}
	switch parts[1] {
	case "ecb", "cbc", "ctr", "cfb", "cfb8", "ofb":
		spec.mode = parts[1]
	default:
		return spec, fmt.Errorf("unsupported cipher mode %q (expected %s)", algorithm, supportedCiphers)
	}
	if spec.family != "aes" && spec.mode != "ecb" && spec.mode != "cbc" {
		return spec, fmt.Errorf("unsupported cipher %q (expected %s)", algorithm, supportedCiphers)
	}
	return spec, nil
}

func (s cipherSpec) newBlock(key []byte) (cipher.Block, error) {
	if s.keySize != 0 && len(key) != s.keySize {
		return nil, fmt.Errorf("key must be %d bytes for this cipher (got %d)", s.keySize, len(key))
	}
	switch s.family {
	case "aes":
		if l := len(key); l != 16 && l != 24 && l != 32 {
			return nil, fmt.Errorf("aes key must be 16, 24 or 32 bytes (got %d)", l)
		}
		return aes.NewCipher(key)
	case "des":
		if len(key) != 8 {
			return nil, fmt.Errorf("des key must be 8 bytes (got %d)", len(key))
		}
		return des.NewCipher(key) //nolint:gosec
	case "3des":
		switch len(key) {
		case 16: // two-key triple DES: K1 K2 K1
			key = append(append([]byte{}, key...), key[:8]...)
		case 24:
		default:
			return nil, fmt.Errorf("3des key must be 16 or 24 bytes (got %d)", len(key))
		}
		return des.NewTripleDESCipher(key) //nolint:gosec
	}
	return nil, fmt.Errorf("unsupported cipher family %q", s.family)
}

// newCipher builds the stateful transform for one direction.
func newCipher(algorithm string, key, iv []byte, encrypt bool) (*Cipher, error) {
	spec, err := parseCipher(algorithm)
	if err != nil {
		return nil, err
	}
	if spec.family == "rc4" {
		if len(key) < 1 || len(key) > 256 {
			return nil, fmt.Errorf("rc4 key must be 1 to 256 bytes (got %d)", len(key))
		}
		c, err := rc4.NewCipher(key) //nolint:gosec
		if err != nil {
			return nil, err
		}
		return &Cipher{stream: c, blockSize: 1}, nil
	}
	block, err := spec.newBlock(key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	if spec.mode != "ecb" && len(iv) != bs {
		return nil, fmt.Errorf("iv must be %d bytes for %s (got %d)", bs, algorithm, len(iv))
	}
	c := &Cipher{blockSize: bs}
	switch spec.mode {
	case "ecb":
		c.block = &ecb{b: block, encrypt: encrypt}
	case "cbc":
		if encrypt {
			c.block = cipher.NewCBCEncrypter(block, iv)
		} else {
			c.block = cipher.NewCBCDecrypter(block, iv)
		}
	case "ctr":
		c.stream, c.blockSize = cipher.NewCTR(block, iv), 1
	case "ofb":
		c.stream, c.blockSize = cipher.NewOFB(block, iv), 1 //nolint:staticcheck // protocols still use OFB
	case "cfb":
		if encrypt {
			c.stream = cipher.NewCFBEncrypter(block, iv) //nolint:staticcheck // protocols still use CFB
		} else {
			c.stream = cipher.NewCFBDecrypter(block, iv) //nolint:staticcheck // protocols still use CFB
		}
		c.blockSize = 1
	case "cfb8":
		c.stream, c.blockSize = newCFB8(block, iv, encrypt), 1
	}
	return c, nil
}

// errNotCreatedByNewCipher guards the zero value a script gets from
// `new crypto.Cipher()`, which would otherwise divide by a zero block size.
var errNotCreatedByNewCipher = errors.New("cipher was not created with crypto.NewEncryptor or crypto.NewDecryptor")

func (c *Cipher) transform(data []byte) ([]byte, error) {
	if c.stream == nil && c.block == nil {
		return nil, errNotCreatedByNewCipher
	}
	out := make([]byte, len(data))
	// DES, 3DES and RC4 are offered on purpose: legacy protocols still use them
	if c.stream != nil {
		c.stream.XORKeyStream(out, data) // codeql[go/weak-cryptographic-algorithm]
		return out, nil
	}
	if len(data)%c.blockSize != 0 {
		return nil, fmt.Errorf("data length %d is not a multiple of the %d byte block size (pad it first, e.g. crypto.Pad)", len(data), c.blockSize)
	}
	c.block.CryptBlocks(out, data) // codeql[go/weak-cryptographic-algorithm]
	return out, nil
}

// Update encrypts or decrypts the next chunk of data. Block modes (ecb,
// cbc) need whole blocks; padding is up to the caller.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const dec = crypto.NewDecryptor('rc4', key, null);
// const plain = dec.Update(encrypted);
// ```
func (c *Cipher) Update(ctx context.Context, data jsutils.BytesLike) (jsutils.Uint8Array, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	out, err := c.transform(raw)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

// NewEncryptor returns a stateful encryptor. Algorithms: aes-ecb, aes-cbc,
// aes-ctr, aes-cfb, aes-cfb8, aes-ofb, des-ecb, des-cbc, 3des-ecb, 3des-cbc
// and rc4 (the AES key size comes from the key, or from names such as
// aes-128-ctr). iv is ignored for ecb and rc4.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const enc = crypto.NewEncryptor('aes-128-ctr', key, iv);
// const out = enc.Update(packet);
// ```
func NewEncryptor(algorithm string, key, iv jsutils.BytesLike) (*Cipher, error) {
	k, v, err := keyAndIV(key, iv)
	if err != nil {
		return nil, err
	}
	return newCipher(algorithm, k, v, true)
}

// NewDecryptor returns a stateful decryptor; see NewEncryptor.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const dec = crypto.NewDecryptor('aes-128-ctr', key, iv);
// const plain = dec.Update(received);
// ```
func NewDecryptor(algorithm string, key, iv jsutils.BytesLike) (*Cipher, error) {
	k, v, err := keyAndIV(key, iv)
	if err != nil {
		return nil, err
	}
	return newCipher(algorithm, k, v, false)
}

// Encrypt encrypts data in one call. Block modes (ecb, cbc) use PKCS#7
// padding unless padding is 'none' (or 'zero' / 'iso7816'); stream modes
// do not pad.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const ct = crypto.Encrypt('aes-cbc', key, iv, 'secret');
// const raw = crypto.Encrypt('des-ecb', key, null, block, 'none');
// ```
func Encrypt(ctx context.Context, algorithm string, key, iv, data jsutils.BytesLike, padding ...string) (jsutils.Uint8Array, error) {
	c, scheme, raw, err := oneShot(algorithm, key, iv, data, padding, true)
	if err != nil {
		return nil, err
	}
	if scheme != "none" {
		if raw, err = pad(raw, c.blockSize, scheme); err != nil {
			return nil, err
		}
	}
	out, err := c.transform(raw)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

// Decrypt decrypts data in one call and removes PKCS#7 padding for block
// modes unless padding is 'none' (or 'zero' / 'iso7816').
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const plain = crypto.Decrypt('aes-cbc', key, iv, ct);
// ```
func Decrypt(ctx context.Context, algorithm string, key, iv, data jsutils.BytesLike, padding ...string) (jsutils.Uint8Array, error) {
	c, scheme, raw, err := oneShot(algorithm, key, iv, data, padding, false)
	if err != nil {
		return nil, err
	}
	out, err := c.transform(raw)
	if err != nil {
		return nil, err
	}
	if scheme != "none" {
		if out, err = unpad(out, c.blockSize, scheme); err != nil {
			return nil, err
		}
	}
	return jsutils.BytesToValue(ctx, out)
}

func oneShot(algorithm string, key, iv, data jsutils.BytesLike, padding []string, encrypt bool) (*Cipher, string, []byte, error) {
	k, v, err := keyAndIV(key, iv)
	if err != nil {
		return nil, "", nil, err
	}
	raw, err := argBytes("data", data)
	if err != nil {
		return nil, "", nil, err
	}
	c, err := newCipher(algorithm, k, v, encrypt)
	if err != nil {
		return nil, "", nil, err
	}
	scheme := "none"
	if c.block != nil {
		scheme = "pkcs7"
	}
	if len(padding) > 0 && padding[0] != "" {
		scheme = strings.ToLower(padding[0])
		if c.block == nil && scheme != "none" {
			return nil, "", nil, fmt.Errorf("%s is a stream mode and does not pad; use padding 'none'", algorithm)
		}
	}
	return c, scheme, raw, nil
}

func keyAndIV(key, iv jsutils.BytesLike) ([]byte, []byte, error) {
	k, err := argBytes("key", key)
	if err != nil {
		return nil, nil, err
	}
	v, err := optionalBytes(iv)
	if err != nil {
		return nil, nil, fmt.Errorf("iv: %w", err)
	}
	return k, v, nil
}

// Seal encrypts and authenticates plaintext with an AEAD cipher and returns
// ciphertext followed by the tag. Algorithms: aes-gcm (12 byte nonce, or any
// other non-empty size) and chacha20-poly1305 (12 byte nonce, or 24 for
// XChaCha20).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const sealed = crypto.Seal('aes-gcm', key, nonce, 'hello', aad);
// ```
func Seal(ctx context.Context, algorithm string, key, nonce, plaintext jsutils.BytesLike, aad ...jsutils.BytesLike) (jsutils.Uint8Array, error) {
	a, n, raw, ad, err := aeadArgs(algorithm, key, nonce, plaintext, aad)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, a.Seal(nil, n, raw, ad)) // codeql[go/weak-cryptographic-algorithm]
}

// Open verifies and decrypts ciphertext||tag produced by Seal. It throws if
// the tag does not match.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const plain = crypto.Open('aes-gcm', key, nonce, sealed, aad);
// ```
func Open(ctx context.Context, algorithm string, key, nonce, ciphertext jsutils.BytesLike, aad ...jsutils.BytesLike) (jsutils.Uint8Array, error) {
	a, n, raw, ad, err := aeadArgs(algorithm, key, nonce, ciphertext, aad)
	if err != nil {
		return nil, err
	}
	out, err := a.Open(nil, n, raw, ad)
	if err != nil {
		return nil, fmt.Errorf("%s: authentication failed", algorithm)
	}
	return jsutils.BytesToValue(ctx, out)
}

func aeadArgs(algorithm string, key, nonce, data jsutils.BytesLike, aad []jsutils.BytesLike) (cipher.AEAD, []byte, []byte, []byte, error) {
	k, err := argBytes("key", key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	n, err := argBytes("nonce", nonce)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	raw, err := argBytes("data", data)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var ad []byte
	if len(aad) > 0 {
		if ad, err = optionalBytes(aad[0]); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("aad: %w", err)
		}
	}
	var a cipher.AEAD
	name := strings.ToLower(strings.TrimSpace(algorithm))
	switch name {
	case "aes-gcm", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm":
		spec := cipherSpec{family: "aes"}
		// a name such as aes-256-gcm fixes the key size
		switch name {
		case "aes-128-gcm":
			spec.keySize = 16
		case "aes-192-gcm":
			spec.keySize = 24
		case "aes-256-gcm":
			spec.keySize = 32
		}
		block, err := spec.newBlock(k)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if len(n) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("nonce cannot be empty")
		}
		if len(n) == 12 {
			a, err = cipher.NewGCM(block)
		} else {
			a, err = cipher.NewGCMWithNonceSize(block, len(n))
		}
		if err != nil {
			return nil, nil, nil, nil, err
		}
	case "chacha20-poly1305", "xchacha20-poly1305":
		// chacha20-poly1305 takes a 12 byte nonce, or a 24 byte one for
		// XChaCha20; xchacha20-poly1305 always uses the 24 byte form
		if name == "xchacha20-poly1305" || len(n) == chacha20poly1305.NonceSizeX {
			a, err = chacha20poly1305.NewX(k)
		} else {
			a, err = chacha20poly1305.New(k)
		}
		if err != nil {
			return nil, nil, nil, nil, err
		}
	default:
		return nil, nil, nil, nil, fmt.Errorf("unsupported AEAD %q (expected aes-gcm or chacha20-poly1305)", algorithm)
	}
	if len(n) != a.NonceSize() {
		return nil, nil, nil, nil, fmt.Errorf("nonce must be %d bytes for %s (got %d)", a.NonceSize(), algorithm, len(n))
	}
	return a, n, raw, ad, nil
}

// Pad pads data to a multiple of blockSize. Schemes: pkcs7 (default), zero
// (zero bytes, nothing added when already aligned) and iso7816 (0x80 then
// zeros).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const padded = crypto.Pad('abc', 8); // abc + 05 05 05 05 05
// ```
func Pad(ctx context.Context, data jsutils.BytesLike, blockSize int, scheme ...string) (jsutils.Uint8Array, error) {
	raw, err := argBytes("data", data)
	if err != nil {
		return nil, err
	}
	out, err := pad(raw, blockSize, firstOr(scheme, "pkcs7"))
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

// Unpad removes padding added by Pad and throws if it is malformed.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const plain = crypto.Unpad(padded, 8);
// ```
func Unpad(ctx context.Context, data jsutils.BytesLike, blockSize int, scheme ...string) (jsutils.Uint8Array, error) {
	raw, err := argBytes("data", data)
	if err != nil {
		return nil, err
	}
	out, err := unpad(raw, blockSize, firstOr(scheme, "pkcs7"))
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

func pad(data []byte, blockSize int, scheme string) ([]byte, error) {
	if blockSize < 1 || blockSize > 255 {
		return nil, fmt.Errorf("block size must be between 1 and 255 (got %d)", blockSize)
	}
	n := blockSize - len(data)%blockSize
	out := append([]byte{}, data...)
	switch strings.ToLower(scheme) {
	case "pkcs7", "pkcs5":
		return append(out, bytes.Repeat([]byte{byte(n)}, n)...), nil
	case "zero":
		if n == blockSize {
			return out, nil
		}
		return append(out, make([]byte, n)...), nil
	case "iso7816":
		return append(append(out, 0x80), make([]byte, n-1)...), nil
	}
	return nil, fmt.Errorf("unsupported padding %q (expected pkcs7, zero, iso7816 or none)", scheme)
}

func unpad(data []byte, blockSize int, scheme string) ([]byte, error) {
	if blockSize < 1 || blockSize > 255 {
		return nil, fmt.Errorf("block size must be between 1 and 255 (got %d)", blockSize)
	}
	if len(data)%blockSize != 0 {
		return nil, fmt.Errorf("data length %d is not a multiple of the block size %d", len(data), blockSize)
	}
	switch strings.ToLower(scheme) {
	case "pkcs7", "pkcs5":
		if len(data) == 0 {
			return nil, fmt.Errorf("invalid pkcs7 padding: no data")
		}
		n := int(data[len(data)-1])
		if n == 0 || n > blockSize || n > len(data) {
			return nil, fmt.Errorf("invalid pkcs7 padding")
		}
		for _, b := range data[len(data)-n:] {
			if int(b) != n {
				return nil, fmt.Errorf("invalid pkcs7 padding")
			}
		}
		return data[:len(data)-n], nil
	case "zero":
		return bytes.TrimRight(data, "\x00"), nil
	case "iso7816":
		i := bytes.LastIndexByte(data, 0x80)
		if i < 0 || len(data)-i > blockSize || len(bytes.Trim(data[i+1:], "\x00")) != 0 {
			return nil, fmt.Errorf("invalid iso7816 padding")
		}
		return data[:i], nil
	}
	return nil, fmt.Errorf("unsupported padding %q (expected pkcs7, zero, iso7816 or none)", scheme)
}

func firstOr(values []string, fallback string) string {
	if len(values) > 0 && values[0] != "" {
		return values[0]
	}
	return fallback
}

func isMissing(value goja.Value) bool {
	return value == nil || goja.IsUndefined(value) || goja.IsNull(value)
}

// ecb applies the block cipher to each block independently.
type ecb struct {
	b       cipher.Block
	encrypt bool
}

func (e *ecb) BlockSize() int { return e.b.BlockSize() }

func (e *ecb) CryptBlocks(dst, src []byte) {
	bs := e.b.BlockSize()
	for i := 0; i < len(src); i += bs {
		if e.encrypt {
			e.b.Encrypt(dst[i:i+bs], src[i:i+bs])
		} else {
			e.b.Decrypt(dst[i:i+bs], src[i:i+bs])
		}
	}
}

// cfb8 is CFB with an 8-bit shift register (used by Netlogon).
type cfb8 struct {
	b       cipher.Block
	reg     []byte
	out     []byte
	encrypt bool
}

func newCFB8(b cipher.Block, iv []byte, encrypt bool) *cfb8 {
	return &cfb8{b: b, reg: append([]byte{}, iv...), out: make([]byte, b.BlockSize()), encrypt: encrypt}
}

func (c *cfb8) XORKeyStream(dst, src []byte) {
	for i := range src {
		c.b.Encrypt(c.out, c.reg)
		in := src[i]
		dst[i] = in ^ c.out[0]
		feedback := dst[i]
		if !c.encrypt {
			feedback = in
		}
		copy(c.reg, c.reg[1:])
		c.reg[len(c.reg)-1] = feedback
	}
}
