package crypto

import (
	"context"
	stdcrypto "crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/structfmt"
)

// maxModulusBits bounds modular arithmetic so a template cannot stall a scan.
const maxModulusBits = 16384

// RSAEncrypt encrypts data with an RSA public key.
// key is a PEM string (public key, RSA public key or certificate), DER bytes,
// an SSH "ssh-rsa" key blob, or { N, E } with N as a BigInt or big-endian bytes.
// padding is 'pkcs1' (default), 'oaep' (hash defaults to sha1) or 'none'
// (raw m^e mod n; data is a big-endian integer and the result is
// left-padded to the modulus size). pkcs1 and none also work with the small
// keys legacy protocols use (e.g. 512-bit RDP server certificates).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const bytes = require('nuclei/bytes');
// const ct = crypto.RSAEncrypt({ N: modulus, E: 65537 }, clientRandom, 'none');
// ```
func RSAEncrypt(ctx context.Context, key goja.Value, data jsutils.BytesLike, options ...string) (jsutils.Uint8Array, error) {
	pub, err := parseRSAKey(key)
	if err != nil {
		return nil, err
	}
	raw, err := argBytes("data", data)
	if err != nil {
		return nil, err
	}
	k := (pub.N.BitLen() + 7) / 8
	var m *big.Int
	switch padding := strings.ToLower(firstOr(options, "pkcs1")); padding {
	case "pkcs1", "pkcs1v15":
		if len(raw) > k-11 {
			return nil, fmt.Errorf("data is %d bytes; pkcs1 padding allows at most %d with a %d-bit key", len(raw), k-11, pub.N.BitLen())
		}
		em := make([]byte, k)
		em[1] = 2
		ps := em[2 : k-len(raw)-1]
		if err := nonZeroRandom(ps); err != nil {
			return nil, err
		}
		copy(em[k-len(raw):], raw)
		m = new(big.Int).SetBytes(em)
	case "none", "raw":
		m = new(big.Int).SetBytes(raw)
		if m.Cmp(pub.N) >= 0 {
			return nil, fmt.Errorf("data is not smaller than the modulus")
		}
	case "oaep":
		h := "sha1"
		if len(options) > 1 && options[1] != "" {
			h = options[1]
		}
		newHash, err := hashFunc(h)
		if err != nil {
			return nil, err
		}
		out, err := rsa.EncryptOAEP(newHash(), rand.Reader, pub, raw, nil)
		if err != nil {
			return nil, err
		}
		return jsutils.BytesToValue(ctx, out)
	default:
		return nil, fmt.Errorf("unsupported rsa padding %q (expected pkcs1, oaep or none)", padding)
	}
	c := new(big.Int).Exp(m, big.NewInt(int64(pub.E)), pub.N)
	return jsutils.BytesToValue(ctx, c.FillBytes(make([]byte, k)))
}

// RSAVerify checks an RSA signature over data (hashed with hashAlg).
// padding is 'pkcs1' (default) or 'pss'. It returns false for a wrong
// signature and throws for an unusable key.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const ok = crypto.RSAVerify(hostKeyBlob, 'sha256', exchangeHash, signature);
// ```
func RSAVerify(key goja.Value, hashAlg string, data, signature jsutils.BytesLike, padding ...string) (bool, error) {
	pub, err := parseRSAKey(key)
	if err != nil {
		return false, err
	}
	h, err := stdHash(hashAlg)
	if err != nil {
		return false, err
	}
	raw, err := argBytes("data", data)
	if err != nil {
		return false, err
	}
	sig, err := argBytes("signature", signature)
	if err != nil {
		return false, err
	}
	hasher := h.New()
	hasher.Write(raw)
	digest := hasher.Sum(nil)
	switch p := strings.ToLower(firstOr(padding, "pkcs1")); p {
	case "pkcs1", "pkcs1v15":
		return rsa.VerifyPKCS1v15(pub, h, digest, sig) == nil, nil
	case "pss":
		return rsa.VerifyPSS(pub, h, digest, sig, nil) == nil, nil
	default:
		return false, fmt.Errorf("unsupported rsa padding %q (expected pkcs1 or pss)", p)
	}
}

func stdHash(name string) (stdcrypto.Hash, error) {
	switch strings.ToLower(strings.ReplaceAll(name, "-", "")) {
	case "md5":
		return stdcrypto.MD5, nil
	case "sha1":
		return stdcrypto.SHA1, nil
	case "sha224":
		return stdcrypto.SHA224, nil
	case "sha256":
		return stdcrypto.SHA256, nil
	case "sha384":
		return stdcrypto.SHA384, nil
	case "sha512":
		return stdcrypto.SHA512, nil
	}
	return 0, fmt.Errorf("unsupported signature hash %q (expected md5, sha1, sha224, sha256, sha384 or sha512)", name)
}

func nonZeroRandom(b []byte) error {
	if _, err := rand.Read(b); err != nil {
		return err
	}
	for i := range b {
		for b[i] == 0 {
			if _, err := rand.Read(b[i : i+1]); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseRSAKey(key goja.Value) (*rsa.PublicKey, error) {
	if isMissing(key) {
		return nil, fmt.Errorf("rsa key is required")
	}
	switch k := key.Export().(type) {
	case string:
		return parseRSAPEM(k)
	case map[string]any:
		n, ok := k["N"]
		if !ok {
			return nil, fmt.Errorf("rsa key object needs N (modulus) and E (exponent)")
		}
		modulus, err := exportedBig("N", n)
		if err != nil {
			return nil, err
		}
		e, ok := k["E"]
		if !ok {
			return nil, fmt.Errorf("rsa key object needs N (modulus) and E (exponent)")
		}
		exponent, err := exportedBig("E", e)
		if err != nil {
			return nil, err
		}
		return newRSAKey(modulus, exponent)
	}
	raw, err := jsutils.ToBytes(key)
	if err != nil {
		return nil, fmt.Errorf("rsa key: %w", err)
	}
	return parseRSADER(raw)
}

func parseRSAPEM(text string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, fmt.Errorf("rsa key string is not PEM")
	}
	switch block.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("certificate key is %T, not rsa", cert.PublicKey)
		}
		return pub, nil
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	}
	return parseRSADER(block.Bytes)
}

func parseRSADER(raw []byte) (*rsa.PublicKey, error) {
	if pub, ok := parseSSHRSA(raw); ok {
		return pub, nil
	}
	if pub, err := x509.ParsePKIXPublicKey(raw); err == nil {
		if rsaPub, ok := pub.(*rsa.PublicKey); ok {
			return rsaPub, nil
		}
		return nil, fmt.Errorf("public key is %T, not rsa", pub)
	}
	if pub, err := x509.ParsePKCS1PublicKey(raw); err == nil {
		return pub, nil
	}
	if cert, err := x509.ParseCertificate(raw); err == nil {
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			return pub, nil
		}
	}
	return nil, fmt.Errorf("rsa key bytes are not a PKIX, PKCS#1, certificate or ssh-rsa key")
}

// parseSSHRSA reads an SSH wire format key: string "ssh-rsa", mpint e, mpint n.
func parseSSHRSA(raw []byte) (*rsa.PublicKey, bool) {
	var fields [][]byte
	for len(raw) >= 4 && len(fields) < 3 {
		n := binary.BigEndian.Uint32(raw)
		if uint64(n) > uint64(len(raw)-4) {
			return nil, false
		}
		fields = append(fields, raw[4:4+n])
		raw = raw[4+n:]
	}
	if len(fields) != 3 || string(fields[0]) != "ssh-rsa" {
		return nil, false
	}
	pub, err := newRSAKey(new(big.Int).SetBytes(fields[2]), new(big.Int).SetBytes(fields[1]))
	return pub, err == nil
}

func newRSAKey(n, e *big.Int) (*rsa.PublicKey, error) {
	if n.Sign() <= 0 || n.BitLen() > maxModulusBits {
		return nil, fmt.Errorf("rsa modulus must be positive and at most %d bits", maxModulusBits)
	}
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
		return nil, fmt.Errorf("rsa exponent %s is out of range", e)
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

func ecdhCurve(name string) (ecdh.Curve, error) {
	switch strings.ToLower(strings.ReplaceAll(name, "-", "")) {
	case "x25519", "curve25519":
		return ecdh.X25519(), nil
	case "p256", "secp256r1", "prime256v1":
		return ecdh.P256(), nil
	case "p384", "secp384r1":
		return ecdh.P384(), nil
	case "p521", "secp521r1":
		return ecdh.P521(), nil
	}
	return nil, fmt.Errorf("unsupported curve %q (expected x25519, p256, p384 or p521)", name)
}

// GenerateKeyPair creates an ephemeral key pair for ECDH and returns
// { PrivateKey, PublicKey } as bytes. Curves: x25519, p256, p384, p521
// (NIST public keys are uncompressed points 04 || X || Y).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const kp = crypto.GenerateKeyPair('x25519');
// // send kp.PublicKey, then crypto.ECDH('x25519', kp.PrivateKey, serverPublic)
// ```
func GenerateKeyPair(ctx context.Context, curve string) (map[string]any, error) {
	c, err := ecdhCurve(curve)
	if err != nil {
		return nil, err
	}
	priv, err := c.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return keyPair(ctx, priv.Bytes(), priv.PublicKey().Bytes())
}

// ECDH computes the shared secret between a private key and a peer's public
// key on the given curve.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const secret = crypto.ECDH('x25519', kp.PrivateKey, serverPublic);
// ```
func ECDH(ctx context.Context, curve string, privateKey, peerPublicKey jsutils.BytesLike) (jsutils.Uint8Array, error) {
	c, err := ecdhCurve(curve)
	if err != nil {
		return nil, err
	}
	rawPriv, err := argBytes("private key", privateKey)
	if err != nil {
		return nil, err
	}
	rawPub, err := argBytes("peer public key", peerPublicKey)
	if err != nil {
		return nil, err
	}
	priv, err := c.NewPrivateKey(rawPriv)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	pub, err := c.NewPublicKey(rawPub)
	if err != nil {
		return nil, fmt.Errorf("peer public key: %w", err)
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, secret)
}

// DHGroup returns a standard MODP Diffie-Hellman group as { P, G, Size }
// with P and G as BigInt and Size in bytes. Names: modp1, modp2, modp5,
// modp14, modp15, modp16, modp17 and modp18 (RFC 2409 and 3526; aliases
// group1, group2, ...).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const g14 = crypto.DHGroup('modp14');
// ```
func DHGroup(name string) (map[string]any, error) {
	p, g, err := namedGroup(name)
	if err != nil {
		return nil, err
	}
	return map[string]any{"P": p, "G": g, "Size": (p.BitLen() + 7) / 8}, nil
}

// DHGenerateKeyPair creates a Diffie-Hellman key pair for a group (a name
// or { P, G }) and returns { PrivateKey, PublicKey } as big-endian bytes,
// the public key left-padded to the group size.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const kp = crypto.DHGenerateKeyPair('modp14');
// ```
func DHGenerateKeyPair(ctx context.Context, group goja.Value) (map[string]any, error) {
	p, g, err := dhGroupArg(group)
	if err != nil {
		return nil, err
	}
	// private key in [2, p-2]
	limit := new(big.Int).Sub(p, big.NewInt(3))
	one, pMinus1 := big.NewInt(1), new(big.Int).Sub(p, big.NewInt(1))
	size := (p.BitLen() + 7) / 8
	// DHComputeSecret rejects public keys outside (1, p-1), so never hand
	// one out: small groups can produce g^x equal to 1 or p-1
	for range 64 {
		x, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		x.Add(x, big.NewInt(2))
		y := new(big.Int).Exp(g, x, p)
		if y.Cmp(one) <= 0 || y.Cmp(pMinus1) >= 0 {
			continue
		}
		return keyPair(ctx, x.FillBytes(make([]byte, size)), y.FillBytes(make([]byte, size)))
	}
	return nil, fmt.Errorf("could not generate a usable key pair: the generator has too small an order in this group")
}

// DHComputeSecret computes the shared secret peerPublicKey^privateKey mod p
// as big-endian bytes left-padded to the group size. It rejects peer keys
// outside (1, p-1).
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const secret = crypto.DHComputeSecret('modp14', kp.PrivateKey, serverPublic);
// ```
func DHComputeSecret(ctx context.Context, group goja.Value, privateKey, peerPublicKey jsutils.BytesLike) (jsutils.Uint8Array, error) {
	p, _, err := dhGroupArg(group)
	if err != nil {
		return nil, err
	}
	x, err := bigArg("private key", privateKey)
	if err != nil {
		return nil, err
	}
	// same bound as ModPow, so a huge exponent cannot stall a scan
	if x.BitLen() > maxModulusBits {
		return nil, fmt.Errorf("private key must be at most %d bits", maxModulusBits)
	}
	y, err := bigArg("peer public key", peerPublicKey)
	if err != nil {
		return nil, err
	}
	pMinus1 := new(big.Int).Sub(p, big.NewInt(1))
	if y.Cmp(big.NewInt(1)) <= 0 || y.Cmp(pMinus1) >= 0 {
		return nil, fmt.Errorf("peer public key is outside (1, p-1)")
	}
	z := new(big.Int).Exp(y, x, p)
	return jsutils.BytesToValue(ctx, z.FillBytes(make([]byte, (p.BitLen()+7)/8)))
}

// ModPow returns base^exponent mod modulus as a BigInt. Arguments may be
// numbers, BigInts or big-endian bytes. A negative exponent computes the
// modular inverse first.
// @example
// ```javascript
// const crypto = require('nuclei/crypto');
// const y = crypto.ModPow(2n, secretExponent, prime);
// ```
func ModPow(base, exponent, modulus goja.Value) (*big.Int, error) {
	b, err := bigArg("base", base)
	if err != nil {
		return nil, err
	}
	e, err := bigArg("exponent", exponent)
	if err != nil {
		return nil, err
	}
	m, err := bigArg("modulus", modulus)
	if err != nil {
		return nil, err
	}
	if m.Sign() <= 0 {
		return nil, fmt.Errorf("modulus must be positive")
	}
	if m.BitLen() > maxModulusBits || e.BitLen() > maxModulusBits {
		return nil, fmt.Errorf("modulus and exponent must be at most %d bits", maxModulusBits)
	}
	z := new(big.Int).Exp(b, e, m)
	if z == nil {
		return nil, fmt.Errorf("base has no inverse modulo the modulus")
	}
	return z, nil
}

func namedGroup(name string) (*big.Int, *big.Int, error) {
	key := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(name, "-", ""), "_", ""))
	key = strings.Replace(key, "group", "modp", 1)
	h, ok := modpPrimes[key]
	if !ok {
		return nil, nil, fmt.Errorf("unknown dh group %q (expected modp1, modp2, modp5, modp14, modp15, modp16, modp17 or modp18)", name)
	}
	p, _ := new(big.Int).SetString(h, 16)
	return p, big.NewInt(2), nil
}

func dhGroupArg(group goja.Value) (*big.Int, *big.Int, error) {
	if isMissing(group) {
		return nil, nil, fmt.Errorf("dh group is required")
	}
	switch v := group.Export().(type) {
	case string:
		return namedGroup(v)
	case map[string]any:
		rawP, okP := v["P"]
		rawG, okG := v["G"]
		if !okP || !okG {
			return nil, nil, fmt.Errorf("dh group object needs P and G")
		}
		p, err := exportedBig("P", rawP)
		if err != nil {
			return nil, nil, err
		}
		g, err := exportedBig("G", rawG)
		if err != nil {
			return nil, nil, err
		}
		if p.Cmp(big.NewInt(5)) < 0 || p.BitLen() > maxModulusBits {
			return nil, nil, fmt.Errorf("dh prime must be between 5 and %d bits", maxModulusBits)
		}
		if g.Cmp(big.NewInt(1)) <= 0 || g.Cmp(p) >= 0 {
			return nil, nil, fmt.Errorf("dh generator must be in (1, p)")
		}
		return p, g, nil
	}
	return nil, nil, fmt.Errorf("dh group must be a name such as 'modp14' or { P, G }")
}

// bigArg converts a number, BigInt or big-endian bytes argument.
func bigArg(name string, value goja.Value) (*big.Int, error) {
	if isMissing(value) {
		return nil, fmt.Errorf("%s is required", name)
	}
	switch v := value.Export().(type) {
	case *big.Int, int64, float64, int:
		n, err := structfmt.Integer(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return n, nil
	case string:
		return nil, fmt.Errorf("%s: pass a number, BigInt or bytes, not a string", name)
	}
	raw, err := jsutils.ToBytes(value)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return new(big.Int).SetBytes(raw), nil
}

// exportedBig converts an exported object field (number, BigInt or bytes).
func exportedBig(name string, value any) (*big.Int, error) {
	switch v := value.(type) {
	case *big.Int, int64, float64, int:
		n, err := structfmt.Integer(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return n, nil
	case string:
		return nil, fmt.Errorf("%s: pass a number, BigInt or bytes, not a string", name)
	}
	raw, err := jsutils.ExportedToBytes(value)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return new(big.Int).SetBytes(raw), nil
}

func keyPair(ctx context.Context, priv, pub []byte) (map[string]any, error) {
	privValue, err := jsutils.BytesToValue(ctx, priv)
	if err != nil {
		return nil, err
	}
	pubValue, err := jsutils.BytesToValue(ctx, pub)
	if err != nil {
		return nil, err
	}
	return map[string]any{"PrivateKey": privValue, "PublicKey": pubValue}, nil
}
