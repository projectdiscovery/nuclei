

/**
 * DHComputeSecret computes the shared secret peerPublicKey^privateKey mod p
 * as big-endian bytes left-padded to the group size. It rejects peer keys
 * outside (1, p-1).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const secret = crypto.DHComputeSecret('modp14', kp.PrivateKey, serverPublic);
 * ```
 */
export function DHComputeSecret(group: any, privateKey: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, peerPublicKey: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Uint8Array | null {
    return null;
}



/**
 * DHGenerateKeyPair creates a Diffie-Hellman key pair for a group (a name
 * or { P, G }) and returns { PrivateKey, PublicKey } as big-endian bytes,
 * the public key left-padded to the group size.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const kp = crypto.DHGenerateKeyPair('modp14');
 * ```
 */
export function DHGenerateKeyPair(group: any): Record<string, any> | null {
    return null;
}



/**
 * DHGroup returns a standard MODP Diffie-Hellman group as { P, G, Size }
 * with P and G as BigInt and Size in bytes. Names: modp1, modp2, modp5,
 * modp14, modp15, modp16, modp17 and modp18 (RFC 2409 and 3526; aliases
 * group1, group2, ...).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const g14 = crypto.DHGroup('modp14');
 * ```
 */
export function DHGroup(name: string): Record<string, any> | null {
    return null;
}



/**
 * Decrypt decrypts data in one call and removes PKCS#7 padding for block
 * modes unless padding is 'none' (or 'zero' / 'iso7816').
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const plain = crypto.Decrypt('aes-cbc', key, iv, ct);
 * ```
 */
export function Decrypt(algorithm: string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, iv: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...padding: string[]): Uint8Array | null {
    return null;
}



/**
 * ECDH computes the shared secret between a private key and a peer's public
 * key on the given curve.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const secret = crypto.ECDH('x25519', kp.PrivateKey, serverPublic);
 * ```
 */
export function ECDH(curve: string, privateKey: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, peerPublicKey: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Uint8Array | null {
    return null;
}



/**
 * Encrypt encrypts data in one call. Block modes (ecb, cbc) use PKCS#7
 * padding unless padding is 'none' (or 'zero' / 'iso7816'); stream modes
 * do not pad.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const ct = crypto.Encrypt('aes-cbc', key, iv, 'secret');
 * const raw = crypto.Encrypt('des-ecb', key, null, block, 'none');
 * ```
 */
export function Encrypt(algorithm: string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, iv: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...padding: string[]): Uint8Array | null {
    return null;
}



/**
 * GenerateKeyPair creates an ephemeral key pair for ECDH and returns
 * { PrivateKey, PublicKey } as bytes. Curves: x25519, p256, p384, p521
 * (NIST public keys are uncompressed points 04 || X || Y).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const kp = crypto.GenerateKeyPair('x25519');
 * // send kp.PublicKey, then crypto.ECDH('x25519', kp.PrivateKey, serverPublic)
 * ```
 */
export function GenerateKeyPair(curve: string): Record<string, any> | null {
    return null;
}



/**
 * HKDF derives length bytes from a secret, salt and info (RFC 5869).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const key = crypto.HKDF('sha256', secret, salt, 'tls13 key', 16);
 * ```
 */
export function HKDF(algorithm: string, secret: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, salt: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, info: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, length: number): Uint8Array | null {
    return null;
}



/**
 * HMAC returns the HMAC of data with the given key and hash algorithm.
 * Several data arguments are authenticated as if concatenated.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const mac = crypto.HMAC('sha256', 'key', 'message');
 * const packetMac = crypto.HMAC('sha256', macKey, seq, packet);
 * ```
 */
export function HMAC(algorithm: string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...data: (Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string)[]): Uint8Array | null {
    return null;
}



/**
 * Hash returns the digest of data as raw bytes. Several data arguments are
 * hashed as if concatenated. Algorithms: md4, md5, sha1, sha224, sha256,
 * sha384, sha512, sha512-256, sha3-256 and sha3-512.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const digest = crypto.Hash('sha256', 'abc');
 * const salted = crypto.Hash('sha1', pad1, key, clientRandom);
 * ```
 */
export function Hash(algorithm: string, ...data: (Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string)[]): Uint8Array | null {
    return null;
}



/**
 * ModPow returns base^exponent mod modulus as a BigInt. Arguments may be
 * numbers, BigInts or big-endian bytes. A negative exponent computes the
 * modular inverse first.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const y = crypto.ModPow(2n, secretExponent, prime);
 * ```
 */
export function ModPow(base: any, exponent: any, modulus: any): bigint | null {
    return null;
}



/**
 * NewDecryptor returns a stateful decryptor; see NewEncryptor.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const dec = crypto.NewDecryptor('aes-128-ctr', key, iv);
 * const plain = dec.Update(received);
 * ```
 */
export function NewDecryptor(algorithm: string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, iv: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Cipher | null {
    return null;
}



/**
 * NewEncryptor returns a stateful encryptor. Algorithms: aes-ecb, aes-cbc,
 * aes-ctr, aes-cfb, aes-cfb8, aes-ofb, des-ecb, des-cbc, 3des-ecb, 3des-cbc
 * and rc4 (the AES key size comes from the key, or from names such as
 * aes-128-ctr). iv is ignored for ecb and rc4.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const enc = crypto.NewEncryptor('aes-128-ctr', key, iv);
 * const out = enc.Update(packet);
 * ```
 */
export function NewEncryptor(algorithm: string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, iv: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Cipher | null {
    return null;
}



/**
 * Open verifies and decrypts ciphertext||tag produced by Seal. It throws if
 * the tag does not match.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const plain = crypto.Open('aes-gcm', key, nonce, sealed, aad);
 * ```
 */
export function Open(algorithm: string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, nonce: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ciphertext: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...aad: (Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string)[]): Uint8Array | null {
    return null;
}



/**
 * PBKDF2 derives length bytes from a password and salt (RFC 8018).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const key = crypto.PBKDF2('sha256', 'password', 'salt', 4096, 32);
 * ```
 */
export function PBKDF2(algorithm: string, password: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, salt: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, iterations: number, length: number): Uint8Array | null {
    return null;
}



/**
 * Pad pads data to a multiple of blockSize. Schemes: pkcs7 (default), zero
 * (zero bytes, nothing added when already aligned) and iso7816 (0x80 then
 * zeros).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const padded = crypto.Pad('abc', 8); // abc + 05 05 05 05 05
 * ```
 */
export function Pad(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, blockSize: number, ...scheme: string[]): Uint8Array | null {
    return null;
}



/**
 * RSAEncrypt encrypts data with an RSA public key.
 * key is a PEM string (public key, RSA public key or certificate), DER bytes,
 * an SSH "ssh-rsa" key blob, or { N, E } with N as a BigInt or big-endian bytes.
 * padding is 'pkcs1' (default), 'oaep' (hash defaults to sha1) or 'none'
 * (raw m^e mod n; data is a big-endian integer and the result is
 * left-padded to the modulus size). pkcs1 and none also work with the small
 * keys legacy protocols use (e.g. 512-bit RDP server certificates).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const bytes = require('nuclei/bytes');
 * const ct = crypto.RSAEncrypt({ N: modulus, E: 65537 }, clientRandom, 'none');
 * ```
 */
export function RSAEncrypt(key: any, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...options: string[]): Uint8Array | null {
    return null;
}



/**
 * RSAVerify checks an RSA signature over data (hashed with hashAlg).
 * padding is 'pkcs1' (default) or 'pss'. It returns false for a wrong
 * signature and throws for an unusable key.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const ok = crypto.RSAVerify(hostKeyBlob, 'sha256', exchangeHash, signature);
 * ```
 */
export function RSAVerify(key: any, hashAlg: string, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, signature: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...padding: string[]): boolean | null {
    return null;
}



/**
 * Seal encrypts and authenticates plaintext with an AEAD cipher and returns
 * ciphertext followed by the tag. Algorithms: aes-gcm (12 byte nonce, or any
 * other non-empty size) and chacha20-poly1305 (12 byte nonce, or 24 for
 * XChaCha20).
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const sealed = crypto.Seal('aes-gcm', key, nonce, 'hello', aad);
 * ```
 */
export function Seal(algorithm: string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, nonce: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, plaintext: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...aad: (Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string)[]): Uint8Array | null {
    return null;
}



/**
 * Unpad removes padding added by Pad and throws if it is malformed.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const plain = crypto.Unpad(padded, 8);
 * ```
 */
export function Unpad(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, blockSize: number, ...scheme: string[]): Uint8Array | null {
    return null;
}



/**
 * Cipher encrypts or decrypts data across several calls, keeping the
 * keystream or CBC chaining state between them, as protocols that
 * encrypt packet after packet (SSH, RDP) need. Create one with
 * NewEncryptor or NewDecryptor.
 * @example
 * ```javascript
 * const crypto = require('nuclei/crypto');
 * const enc = crypto.NewEncryptor('aes-ctr', key, iv);
 * const first = enc.Update(packet1);
 * const second = enc.Update(packet2); // continues the keystream
 * ```
 */
export class Cipher {
    

    // Constructor of Cipher
    constructor() {}
    /**
    * Update encrypts or decrypts the next chunk of data. Block modes (ecb,
    * cbc) need whole blocks; padding is up to the caller.
    * @example
    * ```javascript
    * const crypto = require('nuclei/crypto');
    * const dec = crypto.NewDecryptor('rc4', key, null);
    * const plain = dec.Update(encrypted);
    * ```
    */
    public Update(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Uint8Array | null {
        return null;
    }
    

}

