

/**
 * Digest hashes data in one call and returns the raw digest as a Uint8Array.
 * algorithm is md5, sha1, sha256, sha512 or mmh3.
 * @example
 * ```javascript
 * const hash = require('nuclei/hash');
 * const digest = hash.Digest('sha256', 'hello');
 * ```
 */
export function Digest(algorithm: string, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Uint8Array | null {
    return null;
}



/**
 * New returns a running hash for md5, sha1, sha256, sha512 or mmh3. Sum
 * matches the DSL function of the same name.
 * @example
 * ```javascript
 * const hash = require('nuclei/hash');
 * const h = hash.New('sha256');
 * ```
 */
export function New(algorithm: string): Hash | null {
    return null;
}



/**
 * Hash is a running hash.
 * @example
 * ```javascript
 * const hash = require('nuclei/hash');
 * const h = hash.New('sha256');
 * h.WriteString('hello');
 * log(h.Sum());
 * ```
 */
export class Hash {
    

    // Constructor of Hash
    constructor() {}
    /**
    * Write adds data to the hash. It accepts a Uint8Array, an array of numbers
    * in the range 0-255, an ArrayBuffer, a bytes Buffer or a string (UTF-8).
    * @example
    * ```javascript
    * const hash = require('nuclei/hash');
    * const h = hash.New('sha256');
    * h.Write([104, 105]);
    * ```
    */
    public Write(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): void {
        return;
    }
    

    /**
    * WriteString adds the string data to the hash.
    * @example
    * ```javascript
    * const hash = require('nuclei/hash');
    * const h = hash.New('sha256');
    * h.WriteString('hi');
    * ```
    */
    public WriteString(data: string): void {
        return;
    }
    

    /**
    * Sum returns the hash of the data written so far, formatted as the DSL does.
    * @example
    * ```javascript
    * const hash = require('nuclei/hash');
    * const h = hash.New('mmh3');
    * h.WriteString('hello');
    * log(h.Sum());
    * ```
    */
    public Sum(): string | null {
        return null;
    }
    

    /**
    * Digest returns the hash of the data written so far as raw bytes (a
    * Uint8Array), for protocols that send the digest itself. Sum returns it as
    * text.
    * @example
    * ```javascript
    * const hash = require('nuclei/hash');
    * const h = hash.New('md5');
    * h.WriteString(cookie + challenge);
    * reply.Write(h.Digest()); // 16 raw bytes
    * ```
    */
    public Digest(): Uint8Array | null {
        return null;
    }
    

}

