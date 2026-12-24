// Package crypto exposes hashes, MACs, key derivation, symmetric ciphers and
// public key primitives to javascript templates as nuclei/crypto. Everything
// takes and returns bytes (Uint8Array), so protocol exchanges such as SSH key
// exchange, RDP standard security or IKE can be written without hand-rolled
// cryptography.
package crypto

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"fmt"
	"hash"
	"strings"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"golang.org/x/crypto/md4" //nolint:staticcheck // MD4 is needed for NTLM
)

const supportedHashes = "md4, md5, sha1, sha224, sha256, sha384, sha512, sha512-256, sha3-256 or sha3-512"

// maxIterations bounds PBKDF2 so a template cannot stall a scan. It limits
// both the iteration count and the total work, iterations times the number
// of output blocks.
const maxIterations = 10_000_000

func hashFunc(algorithm string) (func() hash.Hash, error) {
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(algorithm)), "_", "-") {
	case "md4":
		return md4.New, nil
	case "md5":
		return md5.New, nil
	case "sha1", "sha-1":
		return sha1.New, nil
	case "sha224", "sha-224":
		return sha256.New224, nil
	case "sha256", "sha-256":
		return sha256.New, nil
	case "sha384", "sha-384":
		return sha512.New384, nil
	case "sha512", "sha-512":
		return sha512.New, nil
	case "sha512-256", "sha-512/256", "sha512/256":
		return sha512.New512_256, nil
	case "sha3-256":
		return func() hash.Hash { return sha3.New256() }, nil
	case "sha3-512":
		return func() hash.Hash { return sha3.New512() }, nil
	}
	return nil, fmt.Errorf("unsupported hash algorithm %q (expected %s)", algorithm, supportedHashes)
}

// Hash returns the digest of data as raw bytes. Several data arguments are
// hashed as if concatenated. Algorithms: md4, md5, sha1, sha224, sha256,
// sha384, sha512, sha512-256, sha3-256 and sha3-512.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const digest = crypto.Hash('sha256', 'abc');
// const salted = crypto.Hash('sha1', pad1, key, clientRandom);
// ```
func Hash(ctx context.Context, algorithm string, data ...jsutils.BytesLike) (jsutils.Uint8Array, error) {
	newHash, err := hashFunc(algorithm)
	if err != nil {
		return nil, err
	}
	h := newHash()
	if err := writeAll(h, data); err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, h.Sum(nil))
}

// HMAC returns the HMAC of data with the given key and hash algorithm.
// Several data arguments are authenticated as if concatenated.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const mac = crypto.HMAC('sha256', 'key', 'message');
// const packetMac = crypto.HMAC('sha256', macKey, seq, packet);
// ```
func HMAC(ctx context.Context, algorithm string, key jsutils.BytesLike, data ...jsutils.BytesLike) (jsutils.Uint8Array, error) {
	newHash, err := hashFunc(algorithm)
	if err != nil {
		return nil, err
	}
	k, err := argBytes("key", key)
	if err != nil {
		return nil, err
	}
	m := hmac.New(newHash, k)
	if err := writeAll(m, data); err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, m.Sum(nil))
}

// PBKDF2 derives length bytes from a password and salt (RFC 8018).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const key = crypto.PBKDF2('sha256', 'password', 'salt', 4096, 32);
// ```
func PBKDF2(ctx context.Context, algorithm string, password, salt jsutils.BytesLike, iterations, length int) (jsutils.Uint8Array, error) {
	newHash, err := hashFunc(algorithm)
	if err != nil {
		return nil, err
	}
	if iterations < 1 || iterations > maxIterations {
		return nil, fmt.Errorf("iterations must be between 1 and %d (got %d)", maxIterations, iterations)
	}
	if err := checkLength(length); err != nil {
		return nil, err
	}
	// every output block repeats all iterations
	blocks := (length + newHash().Size() - 1) / newHash().Size()
	if int64(iterations)*int64(blocks) > maxIterations {
		return nil, fmt.Errorf("%d iterations for %d output bytes is too much work (iterations times output blocks is at most %d)", iterations, length, maxIterations)
	}
	pw, err := argBytes("password", password)
	if err != nil {
		return nil, err
	}
	s, err := argBytes("salt", salt)
	if err != nil {
		return nil, err
	}
	out, err := pbkdf2.Key(newHash, string(pw), s, iterations, length)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

// HKDF derives length bytes from a secret, salt and info (RFC 5869).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const key = crypto.HKDF('sha256', secret, salt, 'tls13 key', 16);
// ```
func HKDF(ctx context.Context, algorithm string, secret, salt, info jsutils.BytesLike, length int) (jsutils.Uint8Array, error) {
	newHash, err := hashFunc(algorithm)
	if err != nil {
		return nil, err
	}
	if err := checkLength(length); err != nil {
		return nil, err
	}
	sec, err := argBytes("secret", secret)
	if err != nil {
		return nil, err
	}
	s, err := optionalBytes(salt)
	if err != nil {
		return nil, fmt.Errorf("salt: %w", err)
	}
	inf, err := optionalBytes(info)
	if err != nil {
		return nil, fmt.Errorf("info: %w", err)
	}
	out, err := hkdf.Key(newHash, sec, s, string(inf), length)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, out)
}

// writeAll feeds each data argument to h, naming the bad one in errors.
func writeAll(h hash.Hash, data []jsutils.BytesLike) error {
	for i, part := range data {
		raw, err := jsutils.ToBytes(part)
		if err != nil {
			if len(data) == 1 {
				return fmt.Errorf("data: %w", err)
			}
			return fmt.Errorf("data argument %d: %w", i+1, err)
		}
		h.Write(raw)
	}
	return nil
}

func checkLength(length int) error {
	if length < 1 {
		return fmt.Errorf("length must be positive (got %d)", length)
	}
	return jsutils.CheckAllocation(int64(length), "derived key")
}

// argBytes converts a required bytes argument, naming it in errors.
func argBytes(name string, value jsutils.BytesLike) ([]byte, error) {
	raw, err := jsutils.ToBytes(value)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return raw, nil
}

// optionalBytes converts a bytes argument that may be null or undefined.
func optionalBytes(value jsutils.BytesLike) ([]byte, error) {
	if isMissing(value) {
		return nil, nil
	}
	return jsutils.ToBytes(value)
}
