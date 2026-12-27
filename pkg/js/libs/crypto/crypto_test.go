package crypto_test

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/projectdiscovery/goja"
	gojarequire "github.com/projectdiscovery/goja_nodejs/require"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libbytes"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libcrypto"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
)

func newRuntime(t *testing.T) *goja.Runtime {
	t.Helper()
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	gojarequire.NewRegistry().Enable(rt)
	_, err := rt.RunString(`
		const crypto = require('nuclei/crypto');
		const bytes = require('nuclei/bytes');
		const hex = (u) => Array.from(u).map(b => b.toString(16).padStart(2, '0')).join('');
		const h = (s) => bytes.FromHex(s);
		const attempt = (fn) => { try { fn(); return 'no error'; } catch (e) { return String(e); } };
	`)
	require.NoError(t, err)
	return rt
}

func eval(t *testing.T, rt *goja.Runtime, code string) string {
	t.Helper()
	v, err := rt.RunString(code)
	require.NoError(t, err, code)
	return v.String()
}

func expectAll(t *testing.T, rt *goja.Runtime, cases map[string]string) {
	t.Helper()
	for code, want := range cases {
		require.Equal(t, want, eval(t, rt, code), code)
	}
}

func expectErrors(t *testing.T, rt *goja.Runtime, cases map[string]string) {
	t.Helper()
	for code, msg := range cases {
		got := eval(t, rt, `attempt(() => { `+code+` })`)
		require.NotEqual(t, "no error", got, code)
		require.Contains(t, got, msg, code)
	}
}

func TestHashesAndKDFs(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`hex(crypto.Hash('sha256', 'abc'))`:              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		`hex(crypto.Hash('md4', 'abc'))`:                 "a448017aaf21d8525fc10ae87aa6729d",
		`hex(crypto.Hash('md5', ''))`:                    "d41d8cd98f00b204e9800998ecf8427e",
		`hex(crypto.Hash('SHA-1', 'abc'))`:               "a9993e364706816aba3e25717850c26c9cd0d89d",
		`hex(crypto.Hash('sha3-256', ''))`:               "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
		`crypto.Hash('sha512', [1, 2]).length`:           "64",
		`crypto.Hash('sha1', 'x') instanceof Uint8Array`: "true",
		// several parts are hashed as if concatenated
		`hex(crypto.Hash('sha256', 'a', [0x62], new Uint8Array([0x63])))`: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		`hex(crypto.Hash('md5'))`: "d41d8cd98f00b204e9800998ecf8427e",
		`hex(crypto.HMAC('sha256', 'Jefe', 'what do ya ', 'want for nothing?'))`: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		// RFC 4231 test case 2
		`hex(crypto.HMAC('sha256', 'Jefe', 'what do ya want for nothing?'))`: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		// RFC 2202 test case 2
		`hex(crypto.HMAC('md5', 'Jefe', 'what do ya want for nothing?'))`: "750c783e6ab0b503eaa86e310a5db738",
		// RFC 6070
		`hex(crypto.PBKDF2('sha1', 'password', 'salt', 1, 20))`:    "0c60c80f961f0e71f3a9b524af6012062fe037a6",
		`hex(crypto.PBKDF2('sha1', 'password', 'salt', 4096, 20))`: "4b007901b765489abead49d926f721d065a429c1",
		// RFC 5869 test case 1
		`hex(crypto.HKDF('sha256', h('0b'.repeat(22)), h('000102030405060708090a0b0c'), h('f0f1f2f3f4f5f6f7f8f9'), 42))`: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
		// RFC 5869 test case 3: no salt, no info
		`hex(crypto.HKDF('sha256', h('0b'.repeat(22)), null, null, 42))`: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
	})
	expectErrors(t, rt, map[string]string{
		`crypto.Hash('crc32', 'x')`:              "unsupported hash algorithm",
		`crypto.HMAC('sha1', null, 'x')`:         "key:",
		`crypto.Hash('sha1', 'a', {})`:           "data argument 2:",
		`crypto.HMAC('sha1', 'k', {})`:           "data:",
		`crypto.PBKDF2('sha1', 'p', 's', 0, 20)`: "iterations must be between 1",
		`crypto.PBKDF2('sha1', 'p', 's', 1, 0)`:  "length must be positive",
		// 5 output blocks of 5M iterations each is too much work
		`crypto.PBKDF2('sha1', 'p', 's', 5000000, 100)`:   "too much work",
		`crypto.HKDF('sha256', 'k', null, null, 1 << 30)`: "exceeds",
	})
}

// NIST SP 800-38A vectors (first block), key 2b7e1516..., plaintext 6bc1bee2...
func TestSymmetricCiphers(t *testing.T) {
	rt := newRuntime(t)
	_, err := rt.RunString(`
		const K = h('2b7e151628aed2a6abf7158809cf4f3c');
		const IV = h('000102030405060708090a0b0c0d0e0f');
		const P = h('6bc1bee22e409f96e93d7e117393172a');
	`)
	require.NoError(t, err)
	expectAll(t, rt, map[string]string{
		`hex(crypto.Encrypt('aes-ecb', K, null, P, 'none'))`:                                   "3ad77bb40d7a3660a89ecaf32466ef97",
		`hex(crypto.Encrypt('aes-cbc', K, IV, P, 'none'))`:                                     "7649abac8119b246cee98e9b12e9197d",
		`hex(crypto.Encrypt('aes-128-cbc', K, IV, P, 'none'))`:                                 "7649abac8119b246cee98e9b12e9197d",
		`hex(crypto.Encrypt('aes-ctr', K, h('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'), P))`:          "874d6191b620e3261bef6864990db6ce",
		`hex(crypto.Encrypt('aes-ofb', K, IV, P))`:                                             "3b3fd92eb72dad20333449f8e83cfb4a",
		`hex(crypto.Encrypt('aes-cfb', K, IV, P))`:                                             "3b3fd92eb72dad20333449f8e83cfb4a",
		`hex(crypto.Encrypt('aes-cfb8', K, IV, h('6bc1bee22e409f96e93d7e117393172aae2d')))`:    "3b79424c9c0dd436bace9e0ed4586a4f32b9",
		`hex(crypto.Decrypt('aes-cfb8', K, IV, h('3b79424c9c0dd436bace9e0ed4586a4f32b9')))`:    "6bc1bee22e409f96e93d7e117393172aae2d",
		`hex(crypto.Decrypt('aes-cbc', K, IV, h('7649abac8119b246cee98e9b12e9197d'), 'none'))`: "6bc1bee22e409f96e93d7e117393172a",
		// default PKCS#7 padding adds a whole block to aligned data and strips it again
		`crypto.Encrypt('aes-cbc', K, IV, P).length`:                                       "32",
		`hex(crypto.Decrypt('aes-cbc', K, IV, crypto.Encrypt('aes-cbc', K, IV, 'hello')))`: "68656c6c6f",
		// classic DES vector
		`hex(crypto.Encrypt('des-ecb', h('133457799bbcdff1'), null, h('0123456789abcdef'), 'none'))`: "85e813540f0ab405",
		// triple DES with K1 = K2 = K3 is single DES, for both key lengths
		`hex(crypto.Encrypt('3des-ecb', h('133457799bbcdff1'.repeat(3)), null, h('0123456789abcdef'), 'none'))`:                                                              "85e813540f0ab405",
		`hex(crypto.Encrypt('3des-ecb', h('133457799bbcdff1'.repeat(2)), null, h('0123456789abcdef'), 'none'))`:                                                              "85e813540f0ab405",
		`hex(crypto.Decrypt('des-cbc', h('133457799bbcdff1'), h('0011223344556677'), crypto.Encrypt('des-cbc', h('133457799bbcdff1'), h('0011223344556677'), 'secret!!x')))`: "73656372657421217878"[:18],
		// RC4 (Key / Plaintext)
		`hex(crypto.Encrypt('rc4', 'Key', null, 'Plaintext'))`:  "bbf316e8d940af0ad3",
		`hex(crypto.Encrypt('arcfour', 'Wiki', null, 'pedia'))`: "1021bf0420",
		// stateful ciphers continue the keystream / chain across Update calls
		`(function(){
			const enc = crypto.NewEncryptor('rc4', 'Key', null);
			return hex(enc.Update('Plain')) + hex(enc.Update('text'));
		})()`: "bbf316e8d940af0ad3",
		`(function(){
			const iv = h('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
			const enc = crypto.NewEncryptor('aes-ctr', K, iv);
			const a = enc.Update(P.subarray(0, 5)), b = enc.Update(P.subarray(5));
			return hex(bytes.Concat(a, b));
		})()`: "874d6191b620e3261bef6864990db6ce",
		`(function(){
			const enc = crypto.NewEncryptor('aes-cbc', K, IV);
			const two = enc.Update(P) ; const second = enc.Update(P);
			const dec = crypto.NewDecryptor('aes-cbc', K, IV);
			return hex(two) + ' ' + hex(dec.Update(two)) + ' ' + hex(dec.Update(second));
		})()`: "7649abac8119b246cee98e9b12e9197d 6bc1bee22e409f96e93d7e117393172a 6bc1bee22e409f96e93d7e117393172a",
		// padding helpers
		`hex(crypto.Pad('abc', 8))`:                              "6162630505050505",
		`hex(crypto.Pad('abcdefgh', 8)).length`:                  "32",
		`hex(crypto.Pad('abc', 8, 'zero'))`:                      "6162630000000000",
		`hex(crypto.Pad('abcdefgh', 8, 'zero'))`:                 "6162636465666768",
		`hex(crypto.Pad('abc', 8, 'iso7816'))`:                   "6162638000000000",
		`hex(crypto.Unpad(h('6162630505050505'), 8))`:            "616263",
		`hex(crypto.Unpad(h('6162638000000000'), 8, 'iso7816'))`: "616263",
	})
	expectErrors(t, rt, map[string]string{
		`crypto.Encrypt('aes-cbc', K, IV, 'abc', 'none')`:                         "not a multiple of the 16 byte block size",
		`crypto.Encrypt('aes-cbc', K, h('00'), P)`:                                "iv must be 16 bytes",
		`crypto.Encrypt('aes-cbc', h('00'), IV, P)`:                               "aes key must be 16, 24 or 32 bytes",
		`crypto.Encrypt('aes-256-cbc', K, IV, P)`:                                 "key must be 32 bytes",
		`crypto.Encrypt('des-ctr', K, IV, P)`:                                     "unsupported cipher",
		`crypto.Encrypt('blowfish-cbc', K, IV, P)`:                                "unsupported cipher",
		`crypto.Encrypt('aes-ctr', K, IV, P, 'pkcs7')`:                            "stream mode and does not pad",
		`crypto.Decrypt('aes-cbc', K, IV, h('7649abac8119b246cee98e9b12e9197d'))`: "invalid pkcs7 padding",
		`crypto.Unpad(h('6162630505050506'), 8)`:                                  "invalid pkcs7 padding",
		`crypto.Pad('a', 0)`:                                                      "block size must be between 1 and 255",
		`crypto.NewEncryptor('aes-cbc', K, IV).Update('abc')`:                     "not a multiple",
		// the zero value from the class constructor used to divide by zero
		`new crypto.Cipher().Update(P)`: "not created with crypto.NewEncryptor",
	})
}

func TestAEAD(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		// GCM with an all-zero key and nonce: the tag of empty plaintext
		`hex(crypto.Seal('aes-gcm', new Uint8Array(16), new Uint8Array(12), ''))`: "58e2fccefa7e3061367f1d57a4e7455a",
		// test case 2: one zero block
		`hex(crypto.Seal('aes-gcm', new Uint8Array(16), new Uint8Array(12), new Uint8Array(16)))`:                                                    "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
		`hex(crypto.Open('aes-gcm', new Uint8Array(16), new Uint8Array(12), h('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf')))`: "00000000000000000000000000000000",
		`(function(){
			const k = new Uint8Array(32).fill(7), n = new Uint8Array(12).fill(1);
			const sealed = crypto.Seal('chacha20-poly1305', k, n, 'hi', 'aad');
			return sealed.length + ' ' + bytes.ToString(crypto.Open('chacha20-poly1305', k, n, sealed, 'aad'));
		})()`: "18 hi",
		`(function(){
			const k = new Uint8Array(32), n = new Uint8Array(24);
			return bytes.ToString(crypto.Open('xchacha20-poly1305', k, n, crypto.Seal('xchacha20-poly1305', k, n, 'x')));
		})()`: "x",
	})
	expectErrors(t, rt, map[string]string{
		`crypto.Open('aes-gcm', new Uint8Array(16), new Uint8Array(12), h('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bdde'))`:                                  "authentication failed",
		`(function(){ const k = new Uint8Array(32), n = new Uint8Array(12); crypto.Open('chacha20-poly1305', k, n, crypto.Seal('chacha20-poly1305', k, n, 'x', 'a'), 'b'); })()`: "authentication failed",
		`crypto.Seal('aes-gcm', new Uint8Array(16), new Uint8Array(0), 'x')`:                                                                                                     "nonce cannot be empty",
		`crypto.Seal('chacha20-poly1305', new Uint8Array(32), new Uint8Array(5), 'x')`:                                                                                           "nonce must be 12 bytes",
		`crypto.Seal('aes-ccm', new Uint8Array(16), new Uint8Array(12), 'x')`:                                                                                                    "unsupported AEAD",
		// xchacha20-poly1305 never falls back to the 12 byte nonce form
		`crypto.Seal('xchacha20-poly1305', new Uint8Array(32), new Uint8Array(12), 'x')`: "nonce must be 24 bytes",
		// a key size in the name is enforced
		`crypto.Seal('aes-256-gcm', new Uint8Array(16), new Uint8Array(12), 'x')`: "key must be 32 bytes",
		`crypto.Seal('aes-128-gcm', new Uint8Array(32), new Uint8Array(12), 'x')`: "key must be 16 bytes",
	})
}

// small RSA keys as legacy protocols use; crypto/rsa refuses to generate them
func smallRSAKey(t *testing.T, bits int) (n, d *big.Int) {
	t.Helper()
	e := big.NewInt(65537)
	for {
		p, err := rand.Prime(rand.Reader, bits/2)
		require.NoError(t, err)
		q, err := rand.Prime(rand.Reader, bits/2)
		require.NoError(t, err)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
		d = new(big.Int).ModInverse(e, phi)
		n = new(big.Int).Mul(p, q)
		if d != nil && n.BitLen() == bits {
			return n, d
		}
	}
}

func TestRSA(t *testing.T) {
	rt := newRuntime(t)

	t.Run("raw and pkcs1 with a 512-bit key", func(t *testing.T) {
		n, d := smallRSAKey(t, 512)
		require.NoError(t, rt.Set("N", hex.EncodeToString(n.Bytes())))
		for _, padding := range []string{"none", "pkcs1"} {
			out := eval(t, rt, `hex(crypto.RSAEncrypt({ N: h(N), E: 65537 }, h('00112233445566778899'), '`+padding+`'))`)
			c, _ := new(big.Int).SetString(out, 16)
			require.Len(t, out, 128, "ciphertext is left-padded to the modulus size")
			em := new(big.Int).Exp(c, d, n).FillBytes(make([]byte, 64))
			if padding == "none" {
				require.Equal(t, "00112233445566778899", hex.EncodeToString(em[64-10:]))
				require.Equal(t, make([]byte, 64-10), em[:64-10])
				continue
			}
			// 00 02 <non-zero random> 00 message
			require.Equal(t, []byte{0, 2}, em[:2])
			sep := 64 - 10 - 1
			require.Equal(t, byte(0), em[sep])
			require.NotContains(t, em[2:sep], byte(0))
			require.Equal(t, "00112233445566778899", hex.EncodeToString(em[sep+1:]))
		}
		// the modulus may also be a BigInt
		require.Equal(t, "128", eval(t, rt, `hex(crypto.RSAEncrypt({ N: bytes.ToBigInt(h(N)), E: 65537n }, [1], 'none')).length`))
	})

	t.Run("PEM, DER and ssh-rsa keys", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		pkix, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		require.NoError(t, err)
		require.NoError(t, rt.Set("PEM", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}))))
		require.NoError(t, rt.Set("PKCS1PEM", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}))))
		require.NoError(t, rt.Set("DER", hex.EncodeToString(pkix)))
		sshBlob := sshString([]byte("ssh-rsa"))
		sshBlob = append(sshBlob, sshString(big.NewInt(int64(key.E)).Bytes())...)
		sshBlob = append(sshBlob, sshString(append([]byte{0}, key.N.Bytes()...))...)
		require.NoError(t, rt.Set("SSH", hex.EncodeToString(sshBlob)))
		require.NoError(t, rt.Set("NHEX", hex.EncodeToString(key.N.Bytes())))
		require.Equal(t,
			eval(t, rt, `hex(crypto.RSAEncrypt(PEM, [1], 'none'))`),
			eval(t, rt, `hex(crypto.RSAEncrypt(new DataView(h(DER).buffer), [1], 'none'))`),
		)
		require.Equal(t,
			eval(t, rt, `hex(crypto.RSAEncrypt(PEM, [1], 'none'))`),
			eval(t, rt, `hex(crypto.RSAEncrypt({ N: new DataView(h(NHEX).buffer), E: 65537 }, [1], 'none'))`),
		)

		for _, k := range []string{"PEM", "PKCS1PEM", "h(DER)", "h(SSH)"} {
			out := eval(t, rt, `hex(crypto.RSAEncrypt(`+k+`, 'secret', 'oaep', 'sha256'))`)
			ct, _ := hex.DecodeString(out)
			plain, err := rsa.DecryptOAEP(sha256.New(), nil, key, ct, nil)
			require.NoError(t, err, k)
			require.Equal(t, "secret", string(plain), k)
		}

		digest := sha256.Sum256([]byte("signed data"))
		sig, err := rsa.SignPKCS1v15(nil, key, stdcrypto.SHA256, digest[:])
		require.NoError(t, err)
		pss, err := rsa.SignPSS(rand.Reader, key, stdcrypto.SHA256, digest[:], nil)
		require.NoError(t, err)
		require.NoError(t, rt.Set("SIG", hex.EncodeToString(sig)))
		require.NoError(t, rt.Set("PSS", hex.EncodeToString(pss)))
		expectAll(t, rt, map[string]string{
			`crypto.RSAVerify(PEM, 'sha256', 'signed data', h(SIG))`:        "true",
			`crypto.RSAVerify(h(SSH), 'sha256', 'signed data', h(SIG))`:     "true",
			`crypto.RSAVerify(PEM, 'sha256', 'other data', h(SIG))`:         "false",
			`crypto.RSAVerify(PEM, 'sha1', 'signed data', h(SIG))`:          "false",
			`crypto.RSAVerify(PEM, 'sha256', 'signed data', h(PSS), 'pss')`: "true",
		})
	})

	expectErrors(t, rt, map[string]string{
		`crypto.RSAEncrypt('not pem', 'x')`:                            "not PEM",
		`crypto.RSAEncrypt([1, 2, 3], 'x')`:                            "not a PKIX, PKCS#1, certificate or ssh-rsa key",
		`crypto.RSAEncrypt({ N: 3233n }, 'x')`:                         "needs N (modulus) and E (exponent)",
		`crypto.RSAEncrypt({ N: 3233n, E: 1 }, 'x')`:                   "exponent 1 is out of range",
		`crypto.RSAEncrypt({ N: 3233n, E: 17 }, [0x0c, 0xa1], 'none')`: "not smaller than the modulus",
		`crypto.RSAEncrypt({ N: 3233n, E: 17 }, 'x')`:                  "pkcs1 padding allows at most",
		`crypto.RSAEncrypt({ N: 3233n, E: 17 }, 'x', 'pss')`:           "unsupported rsa padding",
		`crypto.RSAEncrypt({ N: '3233', E: 17 }, 'x', 'none')`:         "not a string",
	})
	// textbook RSA: n = 61 * 53, e = 17, m = 65 -> c = 2790
	require.Equal(t, "2790", eval(t, rt, `String(bytes.ToBigInt(crypto.RSAEncrypt({ N: 3233n, E: 17 }, [65], 'none')))`))

	// The modulus bound applies to keys parsed from DER, PEM and ssh-rsa too.
	n := new(big.Int).Lsh(big.NewInt(1), 16384)
	n.Add(n, big.NewInt(1))
	bigDER, err := asn1.Marshal(struct {
		N *big.Int
		E int
	}{n, 65537})
	require.NoError(t, err)
	require.NoError(t, rt.Set("BIGDER", hex.EncodeToString(bigDER)))
	bigSSH := sshString([]byte("ssh-rsa"))
	bigSSH = append(bigSSH, sshString(big.NewInt(65537).Bytes())...)
	bigSSH = append(bigSSH, sshString(append([]byte{0}, n.Bytes()...))...)
	require.NoError(t, rt.Set("BIGSSH", hex.EncodeToString(bigSSH)))
	expectErrors(t, rt, map[string]string{
		`crypto.RSAEncrypt(h(BIGDER), [1], 'none')`: "at most 16384 bits",
		`crypto.RSAEncrypt(h(BIGSSH), [1], 'none')`: "at most 16384 bits",
	})
}

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func TestKeyAgreement(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		// RFC 7748 section 6.1
		`hex(crypto.ECDH('x25519', h('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'), h('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')))`: "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
		`(function(){
			const out = [];
			for (const curve of ['x25519', 'p256', 'p384', 'p521']) {
				const a = crypto.GenerateKeyPair(curve), b = crypto.GenerateKeyPair(curve);
				const s1 = crypto.ECDH(curve, a.PrivateKey, b.PublicKey), s2 = crypto.ECDH(curve, b.PrivateKey, a.PublicKey);
				out.push(curve + ':' + bytes.Equal(s1, s2) + ':' + a.PublicKey.length);
			}
			return out.join(' ');
		})()`: "x25519:true:32 p256:true:65 p384:true:97 p521:true:133",
		`typeof crypto.DHGroup('modp14').P`: "bigint",
		`crypto.DHGroup('group14').Size`:    "256",
		`crypto.DHGroup('modp1').Size`:      "96",
		`crypto.DHGroup('MODP-18').G`:       "2",
		`(function(){
			const out = [];
			for (const g of ['modp2', 'modp14', { P: 23n, G: 5n }]) {
				const a = crypto.DHGenerateKeyPair(g), b = crypto.DHGenerateKeyPair(g);
				const s1 = crypto.DHComputeSecret(g, a.PrivateKey, b.PublicKey), s2 = crypto.DHComputeSecret(g, b.PrivateKey, a.PublicKey);
				out.push(bytes.Equal(s1, s2) + ':' + a.PublicKey.length + ':' + s1.length);
			}
			return out.join(' ');
		})()`: "true:128:128 true:256:256 true:1:1",
		// the public key is g^x mod p
		`(function(){
			const kp = crypto.DHGenerateKeyPair('modp2'), g = crypto.DHGroup('modp2');
			return crypto.ModPow(2n, kp.PrivateKey, g.P) === bytes.ToBigInt(kp.PublicKey);
		})()`: "true",
		// in a tiny group g^x is 1 or p-1 for some private keys: generated
		// pairs must always be usable (this used to fail about 1 in 10 runs)
		`(function(){
			const g = { P: 23n, G: 5n };
			for (let i = 0; i < 400; i++) {
				const a = crypto.DHGenerateKeyPair(g), b = crypto.DHGenerateKeyPair(g);
				if (!bytes.Equal(crypto.DHComputeSecret(g, a.PrivateKey, b.PublicKey), crypto.DHComputeSecret(g, b.PrivateKey, a.PublicKey))) return 'mismatch';
			}
			return 'ok';
		})()`: "ok",
		`crypto.ModPow(4, 13, 497)`:                "445",
		`crypto.ModPow(2n, 10n, 1000n)`:            "24",
		`crypto.ModPow(3, -1, 11)`:                 "4",
		`typeof crypto.ModPow(2, 3, 5)`:            "bigint",
		`crypto.ModPow([1, 0], [2], [0x27, 0x10])`: "5536", // 256^2 mod 10000
		`crypto.DHComputeSecret({ P: new DataView(h('0f').buffer), G: 2n }, 1n, 3n).length`: "1",
	})
	expectErrors(t, rt, map[string]string{
		`crypto.ECDH('x448', [1], [2])`:                                             "unsupported curve",
		`crypto.ECDH('p256', crypto.GenerateKeyPair('p256').PrivateKey, [4, 1, 2])`: "peer public key",
		// X25519 refuses a low-order point (all-zero shared secret)
		`crypto.ECDH('x25519', crypto.GenerateKeyPair('x25519').PrivateKey, new Uint8Array(32))`: "",
		`crypto.DHGroup('modp3')`:                                              "unknown dh group",
		`crypto.DHComputeSecret({ P: 15n, G: 2n }, -1n, 3n)`:                   "must not be negative",
		`crypto.DHComputeSecret('modp2', [5], [1])`:                            "outside (1, p-1)",
		`crypto.DHComputeSecret('modp2', [5], crypto.DHGroup('modp2').P - 1n)`: "outside (1, p-1)",
		// the exponent is bounded like ModPow's
		`crypto.DHComputeSecret('modp2', new Uint8Array(3000).fill(1), [5, 5])`: "private key must be at most",
		`crypto.DHGenerateKeyPair({ P: 23n })`:                                  "needs P and G",
		`crypto.DHGenerateKeyPair({ P: 23n, G: 23n })`:                          "generator must be in (1, p)",
		`crypto.ModPow(2, 3, 0)`:                                                "modulus must be positive",
		`crypto.ModPow(2, -1, 4)`:                                               "has no inverse",
		`crypto.ModPow('2', 3, 5)`:                                              "not a string",
	})
}

// The generated MODP primes must be the RFC values: safe primes of the
// stated size with the fixed leading and trailing 64 one bits.
func TestMODPGroupsAreSafePrimes(t *testing.T) {
	rt := newRuntime(t)
	for name, bits := range map[string]int{"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048, "modp15": 3072, "modp16": 4096, "modp17": 6144, "modp18": 8192} {
		t.Run(name, func(t *testing.T) {
			if testing.Short() && bits > 2048 {
				t.Skip("slow")
			}
			p, ok := new(big.Int).SetString(eval(t, rt, fmt.Sprintf(`crypto.DHGroup('%s').P.toString(16)`, name)), 16)
			require.True(t, ok)
			require.Equal(t, bits, p.BitLen())
			text := fmt.Sprintf("%X", p)
			require.True(t, strings.HasPrefix(text, "FFFFFFFFFFFFFFFFC90FDAA22168C234"), name)
			require.True(t, strings.HasSuffix(text, "FFFFFFFFFFFFFFFF"), name)
			require.True(t, p.ProbablyPrime(4), name)
			q := new(big.Int).Rsh(p, 1)
			require.True(t, q.ProbablyPrime(4), "(p-1)/2 of %s", name)
		})
	}
}
