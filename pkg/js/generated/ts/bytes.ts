

/**
 * Concat joins any number of byte values into one Uint8Array.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const all = bytes.Concat([1, 2], new Uint8Array([3]), 'AB');
 * ```
 */
export function Concat(...parts: (Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string)[]): Uint8Array | null {
    return null;
}



/**
 * Equal reports whether two byte values hold the same bytes.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * log(bytes.Equal([1, 2], new Uint8Array([1, 2]))); // true
 * ```
 */
export function Equal(a: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, b: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): boolean | null {
    return null;
}



/**
 * FromBase64 decodes standard or url-safe base64, with or without padding.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const data = bytes.FromBase64('3q2+7w==');
 * ```
 */
export function FromBase64(data: string): Uint8Array | null {
    return null;
}



/**
 * FromBigInt writes a non-negative integer as bytes, big endian unless 'le'
 * is given. With size the result is padded to exactly size bytes (and it
 * throws if the value does not fit); without it (or 0) the minimal length
 * is used.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const be = bytes.FromBigInt(65537n);           // 01 00 01
 * const le = bytes.FromBigInt(secret, 64, 'le');
 * ```
 */
export function FromBigInt(value: any, size: number, ...endian: string[]): Uint8Array | null {
    return null;
}



/**
 * FromHex decodes a hex string into bytes. Whitespace is ignored.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const data = bytes.FromHex('de ad be ef');
 * ```
 */
export function FromHex(data: string): Uint8Array | null {
    return null;
}



/**
 * FromString encodes a string into bytes using the given encoding
 * (utf8 by default; also latin1/binary, ascii, utf16le, utf16be, mutf8, hex,
 * base64 and base64url).
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const utf8 = bytes.FromString('é');            // [0xc3, 0xa9]
 * const raw = bytes.FromString('\xff\x00', 'latin1'); // [0xff, 0x00]
 * ```
 */
export function FromString(data: string, ...encoding: string[]): Uint8Array | null {
    return null;
}



/**
 * Hexdump returns a hexdump of the given bytes.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * log(bytes.Hexdump([0x41, 0x42]));
 * ```
 */
export function Hexdump(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): string | null {
    return null;
}



/**
 * IndexOf returns the offset of the first occurrence of needle in haystack
 * at or after from (default 0), or -1 when it is not present.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * log(bytes.IndexOf('hello world', 'world')); // 6
 * ```
 */
export function IndexOf(haystack: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, needle: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...from: number[]): number | null {
    return null;
}



/**
 * ToBase64 encodes bytes as standard padded base64.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * log(bytes.ToBase64([0xde, 0xad, 0xbe, 0xef])); // '3q2+7w=='
 * ```
 */
export function ToBase64(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): string | null {
    return null;
}



/**
 * ToBase64URL encodes bytes as url-safe base64 without padding.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * log(bytes.ToBase64URL([0xfb, 0xff])); // '-_8'
 * ```
 */
export function ToBase64URL(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): string | null {
    return null;
}



/**
 * ToBigInt reads bytes as an unsigned integer, big endian unless 'le' is
 * given.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const n = bytes.ToBigInt([0x01, 0x00]);       // 256n
 * const m = bytes.ToBigInt(modulusLE, 'le');
 * ```
 */
export function ToBigInt(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...endian: string[]): bigint | null {
    return null;
}



/**
 * ToHex encodes bytes as a lowercase hex string.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * log(bytes.ToHex([0xde, 0xad])); // 'dead'
 * ```
 */
export function ToHex(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): string | null {
    return null;
}



/**
 * ToString decodes bytes into a string using the given encoding (utf8 by
 * default). Use latin1 to turn arbitrary binary data into a string without
 * losing bytes.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * log(bytes.ToString([104, 105]));               // 'hi'
 * log(bytes.ToString([0xff, 0x41], 'latin1'));   // '\xffA'
 * log(bytes.ToString([0xde, 0xad], 'hex'));      // 'dead'
 * ```
 */
export function ToString(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...encoding: string[]): string | null {
    return null;
}



/**
 * Xor returns data XORed with key, repeating the key as needed.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const masked = bytes.Xor([0x41, 0x42], [0xff]);
 * ```
 */
export function Xor(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, key: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Uint8Array | null {
    return null;
}



/**
 * Buffer is a growable byte buffer used to build binary messages.
 * Every write method returns the buffer so calls can be chained.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const buf = new bytes.Buffer();
 * ```
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * // optionally it accepts initial bytes (Uint8Array, number[], ArrayBuffer, Buffer or string)
 * const buf = new bytes.Buffer([1, 2, 3]);
 * ```
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * // build a length prefixed message: [u32 length][u16 type][body]
 * const msg = new bytes.Buffer();
 * const at = msg.Reserve('>I');
 * msg.WriteU16BE(1).WriteString('hello');
 * msg.PatchLength(at, '>I');
 * ```
 */
export class Buffer {
    

    // Constructor of Buffer
    constructor() {}
    /**
    * Write appends bytes to the buffer. It accepts a Uint8Array, an array of
    * numbers in the range 0-255, an ArrayBuffer, another Buffer or a string
    * (written as UTF-8). Values outside the byte range are rejected.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.Write([1, 2, 3]).Write(new Uint8Array([0xff]));
    * ```
    */
    public Write(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Buffer | null {
        return null;
    }
    

    /**
    * WriteString appends the given string, as UTF-8 by default or in the given
    * encoding (latin1, ascii, utf16le, utf16be, mutf8, hex, base64).
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteString('hello');
    * buffer.WriteString('WORKGROUP', 'utf16le');
    * ```
    */
    public WriteString(data: string, ...encoding: string[]): Buffer | null {
        return null;
    }
    

    /**
    * WriteU24LE appends an unsigned 24-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU24LE(0x010203); // 03 02 01
    * ```
    */
    public WriteU24LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU24BE appends an unsigned 24-bit big endian integer (e.g. TLS
    * handshake lengths).
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU24BE(0x010203); // 01 02 03
    * ```
    */
    public WriteU24BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU48LE appends an unsigned 48-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU48LE(1);
    * ```
    */
    public WriteU48LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU48BE appends an unsigned 48-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU48BE(1);
    * ```
    */
    public WriteU48BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WritePrefixed appends data preceded by its length, encoded with a single
    * integer field format such as 'B', '>H', '<I' or 'u24be'. Strings are
    * written as UTF-8 unless an encoding is given.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WritePrefixed('>H', 'java.lang.String');           // Java writeUTF style
    * buffer.WritePrefixed('<I', 'admin', 'utf16le');
    * buffer.WritePrefixed('B', [0xde, 0xad]);
    * ```
    */
    public WritePrefixed(format: string, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...encoding: string[]): Buffer | null {
        return null;
    }
    

    /**
    * WriteLatin1 appends a binary string: every character becomes one byte, so
    * "\xff" is written as the single byte 0xff. Characters above \xff are
    * rejected.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteLatin1('\xff\x00\x80');
    * ```
    */
    public WriteLatin1(data: string): Buffer | null {
        return null;
    }
    

    /**
    * WriteHex decodes a hex string (whitespace is ignored) and appends it.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteHex('de ad be ef');
    * ```
    */
    public WriteHex(data: string): Buffer | null {
        return null;
    }
    

    /**
    * WriteCString appends the given string as UTF-8 followed by a NUL byte.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteCString('admin');
    * ```
    */
    public WriteCString(data: string): Buffer | null {
        return null;
    }
    

    /**
    * WriteU8 appends an unsigned 8-bit integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU8(0xff);
    * ```
    */
    public WriteU8(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteI8 appends a signed 8-bit integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteI8(-1);
    * ```
    */
    public WriteI8(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU16LE appends an unsigned 16-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU16LE(0x0102);
    * ```
    */
    public WriteU16LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU16BE appends an unsigned 16-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU16BE(0x0102);
    * ```
    */
    public WriteU16BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteI16LE appends a signed 16-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteI16LE(-2);
    * ```
    */
    public WriteI16LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteI16BE appends a signed 16-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteI16BE(-2);
    * ```
    */
    public WriteI16BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU32LE appends an unsigned 32-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU32LE(0xdeadbeef);
    * ```
    */
    public WriteU32LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU32BE appends an unsigned 32-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU32BE(0xdeadbeef);
    * ```
    */
    public WriteU32BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteI32LE appends a signed 32-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteI32LE(-2);
    * ```
    */
    public WriteI32LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteI32BE appends a signed 32-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteI32BE(-2);
    * ```
    */
    public WriteI32BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU64LE appends an unsigned 64-bit little endian integer. Values beyond
    * 2^53 must be passed as BigInt.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU64LE(0xfffffffffffffffen);
    * ```
    */
    public WriteU64LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteU64BE appends an unsigned 64-bit big endian integer. Values beyond
    * 2^53 must be passed as BigInt.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteU64BE(1);
    * ```
    */
    public WriteU64BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteI64LE appends a signed 64-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteI64LE(-1n);
    * ```
    */
    public WriteI64LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteI64BE appends a signed 64-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteI64BE(-1);
    * ```
    */
    public WriteI64BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteF32LE appends a 32-bit little endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteF32LE(1.5);
    * ```
    */
    public WriteF32LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteF32BE appends a 32-bit big endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteF32BE(1.5);
    * ```
    */
    public WriteF32BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteF64LE appends a 64-bit little endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteF64LE(1.5);
    * ```
    */
    public WriteF64LE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteF64BE appends a 64-bit big endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteF64BE(1.5);
    * ```
    */
    public WriteF64BE(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteUvarint appends an unsigned LEB128 / protobuf varint.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteUvarint(300); // ac 02
    * ```
    */
    public WriteUvarint(value: any): Buffer | null {
        return null;
    }
    

    /**
    * WriteVarint appends a signed zigzag varint (protobuf sint64).
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteVarint(-1); // 01
    * ```
    */
    public WriteVarint(value: any): Buffer | null {
        return null;
    }
    

    /**
    * Fill appends count copies of a byte (0 when not given).
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.Fill(1000, 0x41); // 'A' * 1000
    * ```
    */
    public Fill(count: number, ...value: any[]): Buffer | null {
        return null;
    }
    

    /**
    * Align pads the buffer with a byte (0 when not given) until its length is
    * a multiple of boundary.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteString('abc').Align(4); // 61 62 63 00
    * ```
    */
    public Align(boundary: number, ...value: any[]): Buffer | null {
        return null;
    }
    

    /**
    * Pack packs values according to a struct format (see structs.Pack) and
    * appends them.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.Pack('>HI', [1, 2]);
    * ```
    */
    public Pack(format: string, values: any): Buffer | null {
        return null;
    }
    

    /**
    * Reserve appends zero bytes for a field of the given struct format (e.g.
    * '>I') or wide integer ('u24be', 'u24le', 'u48be', 'u48le') and returns its
    * offset, to be filled later with PatchLength or PatchPack.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * const at = buffer.Reserve('>H');
    * ```
    */
    public Reserve(format: string): number | null {
        return null;
    }
    

    /**
    * PatchLength writes, at offset, the number of bytes that follow the field
    * (optionally plus adjust) using a single integer struct format such as
    * '>I'. Use it with Reserve to fill in length prefixes.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * const at = buffer.Reserve('>I');
    * buffer.WriteString('payload');
    * buffer.PatchLength(at, '>I');    // 7
    * // or, when the length includes the 4 byte field itself
    * buffer.PatchLength(at, '>I', 4); // 11
    * ```
    */
    public PatchLength(offset: number, format: string, ...adjust: number[]): Buffer | null {
        return null;
    }
    

    /**
    * PatchPack packs values with a struct format and writes them at offset,
    * overwriting existing bytes.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.Fill(4);
    * buffer.PatchPack(0, '>H', 0xbeef);
    * ```
    */
    public PatchPack(offset: number, format: string, values: any): Buffer | null {
        return null;
    }
    

    /**
    * Patch writes bytes at offset, overwriting existing bytes.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer([0, 0, 0]);
    * buffer.Patch(1, [0xff]);
    * ```
    */
    public Patch(offset: number, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Buffer | null {
        return null;
    }
    

    /**
    * Bytes returns a copy of the buffer contents as a Uint8Array.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteString('hello');
    * log(buffer.Bytes());
    * ```
    */
    public Bytes(): Uint8Array | null {
        return null;
    }
    

    /**
    * String returns the buffer contents decoded as UTF-8.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteString('hello');
    * log(buffer.String());
    * ```
    */
    public String(): string {
        return "";
    }
    

    /**
    * Len returns the number of bytes in the buffer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteString('hello');
    * log(buffer.Len());
    * ```
    */
    public Len(): number {
        return 0;
    }
    

    /**
    * Hex returns the buffer contents as a lowercase hex string.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteString('hello');
    * log(buffer.Hex());
    * ```
    */
    public Hex(): string {
        return "";
    }
    

    /**
    * Hexdump returns a hexdump of the buffer contents.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer();
    * buffer.WriteString('hello');
    * log(buffer.Hexdump());
    * ```
    */
    public Hexdump(): string {
        return "";
    }
    

    /**
    * Reset empties the buffer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer([1, 2]);
    * buffer.Reset();
    * ```
    */
    public Reset(): Buffer {
        return this;
    }
    

    /**
    * Truncate keeps only the first n bytes of the buffer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const buffer = new bytes.Buffer([1, 2, 3]);
    * buffer.Truncate(1);
    * ```
    */
    public Truncate(n: number): Buffer | null {
        return null;
    }
    

}



/**
 * Reader reads binary data sequentially from a byte array, keeping track
 * of the current offset. Reads past the end throw an error that includes
 * the offset and the number of bytes remaining.
 * @example
 * ```javascript
 * const bytes = require('nuclei/bytes');
 * const r = new bytes.Reader([0, 0, 0, 5, 104, 101, 108, 108, 111]);
 * const len = r.ReadU32BE();
 * const body = r.ReadString(len); // 'hello'
 * ```
 */
export class Reader {
    

    // Constructor of Reader
    constructor() {}
    /**
    * Len returns the total number of bytes in the reader.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * log(r.Len()); // 3
    * ```
    */
    public Len(): number {
        return 0;
    }
    

    /**
    * Offset returns the current read offset.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * r.ReadU8();
    * log(r.Offset()); // 1
    * ```
    */
    public Offset(): number {
        return 0;
    }
    

    /**
    * Remaining returns the number of unread bytes.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * r.ReadU8();
    * log(r.Remaining()); // 2
    * ```
    */
    public Remaining(): number {
        return 0;
    }
    

    /**
    * EOF returns true when every byte has been read.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1]);
    * while (!r.EOF()) log(r.ReadU8());
    * ```
    */
    public EOF(): boolean {
        return false;
    }
    

    /**
    * Seek moves the read offset to an absolute position.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * r.Seek(2);
    * ```
    */
    public Seek(offset: number): Reader | null {
        return null;
    }
    

    /**
    * Skip advances the read offset by n bytes.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * r.Skip(2);
    * ```
    */
    public Skip(n: number): Reader | null {
        return null;
    }
    

    /**
    * ReadBytes reads n bytes.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * const two = r.ReadBytes(2);
    * ```
    */
    public ReadBytes(n: number): Uint8Array | null {
        return null;
    }
    

    /**
    * Peek returns the next n bytes without advancing.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * const next = r.Peek(1);
    * ```
    */
    public Peek(n: number): Uint8Array | null {
        return null;
    }
    

    /**
    * Rest reads every remaining byte.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * r.ReadU8();
    * const rest = r.Rest(); // [2, 3]
    * ```
    */
    public Rest(): Uint8Array | null {
        return null;
    }
    

    /**
    * ReadString reads n bytes and decodes them as UTF-8, or in the given
    * encoding (latin1, ascii, utf16le, utf16be, mutf8, hex, base64).
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader('hello');
    * log(r.ReadString(5));
    * ```
    */
    public ReadString(n: number, ...encoding: string[]): string | null {
        return null;
    }
    

    /**
    * ReadPrefixedBytes reads a length field with the given format ('B', '>H',
    * '<I', 'u24be', ...) and then that many bytes. On error nothing is
    * consumed.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 2, 0xde, 0xad]);
    * const body = r.ReadPrefixedBytes('>H'); // Uint8Array [0xde, 0xad]
    * ```
    */
    public ReadPrefixedBytes(format: string): Uint8Array | null {
        return null;
    }
    

    /**
    * ReadPrefixedString reads a length field with the given format and then a
    * string of that many bytes, as UTF-8 or in the given encoding. On error
    * nothing is consumed.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 5, 104, 101, 108, 108, 111]);
    * log(r.ReadPrefixedString('>H')); // 'hello'
    * ```
    */
    public ReadPrefixedString(format: string, ...encoding: string[]): string | null {
        return null;
    }
    

    /**
    * ReadU24LE reads an unsigned 24-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([3, 2, 1]);
    * log(r.ReadU24LE()); // 0x010203
    * ```
    */
    public ReadU24LE(): any | null {
        return null;
    }
    

    /**
    * ReadU24BE reads an unsigned 24-bit big endian integer (e.g. TLS handshake
    * lengths).
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2, 3]);
    * log(r.ReadU24BE()); // 0x010203
    * ```
    */
    public ReadU24BE(): any | null {
        return null;
    }
    

    /**
    * ReadU48LE reads an unsigned 48-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 0, 0, 0, 0, 0]);
    * log(r.ReadU48LE()); // 1
    * ```
    */
    public ReadU48LE(): any | null {
        return null;
    }
    

    /**
    * ReadU48BE reads an unsigned 48-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 0, 0, 0, 0, 1]);
    * log(r.ReadU48BE()); // 1
    * ```
    */
    public ReadU48BE(): any | null {
        return null;
    }
    

    /**
    * Align skips to the next offset that is a multiple of n (counted from the
    * start of the data), as NDR and XDR padding need.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 0, 0, 0, 2, 0, 0, 0]);
    * r.ReadU8();
    * r.Align(4);
    * log(r.ReadU32LE()); // 2
    * ```
    */
    public Align(n: number): Reader | null {
        return null;
    }
    

    /**
    * Has reports whether at least n more bytes can be read.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 2]);
    * log(r.Has(2), r.Has(3)); // true false
    * ```
    */
    public Has(n: number): boolean {
        return false;
    }
    

    /**
    * Mark saves the current offset so a speculative parse can be undone with
    * Rewind or kept with Commit. Marks nest. It returns the saved offset.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 1, 2, 3]);
    * r.Mark();
    * try { r.ReadU32BE(); r.Commit(); } catch (e) { r.Rewind(); }
    * ```
    */
    public Mark(): number {
        return 0;
    }
    

    /**
    * Rewind returns to the offset saved by the most recent Mark and drops
    * that mark.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 1]);
    * r.Mark();
    * r.ReadU16BE();
    * r.Rewind(); // back at offset 0
    * ```
    */
    public Rewind(): Reader | null {
        return null;
    }
    

    /**
    * Commit drops the most recent Mark, keeping the current offset.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 1]);
    * r.Mark();
    * r.ReadU16BE();
    * r.Commit(); // stays at offset 2
    * ```
    */
    public Commit(): Reader | null {
        return null;
    }
    

    /**
    * ReadLatin1 reads n bytes as a binary string (one character per byte),
    * which preserves every byte value.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0xff, 0x41]);
    * log(r.ReadLatin1(2)); // '\xffA'
    * ```
    */
    public ReadLatin1(n: number): string | null {
        return null;
    }
    

    /**
    * ReadHex reads n bytes and returns them as a hex string.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0xde, 0xad]);
    * log(r.ReadHex(2)); // 'dead'
    * ```
    */
    public ReadHex(n: number): string | null {
        return null;
    }
    

    /**
    * ReadCString reads a NUL terminated string, consuming the NUL.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([104, 105, 0, 1]);
    * log(r.ReadCString()); // 'hi'
    * ```
    */
    public ReadCString(): string | null {
        return null;
    }
    

    /**
    * ReadUntil reads up to the next occurrence of delimiter and returns the
    * bytes before it; the delimiter is consumed but not returned.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader('HTTP/1.1 200 OK\r\nServer: x\r\n');
    * const status = bytes.ToString(r.ReadUntil('\r\n'));
    * ```
    */
    public ReadUntil(delimiter: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): Uint8Array | null {
        return null;
    }
    

    /**
    * ReadU8 reads an unsigned 8-bit integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([255]);
    * log(r.ReadU8()); // 255
    * ```
    */
    public ReadU8(): any | null {
        return null;
    }
    

    /**
    * ReadI8 reads a signed 8-bit integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([255]);
    * log(r.ReadI8()); // -1
    * ```
    */
    public ReadI8(): any | null {
        return null;
    }
    

    /**
    * ReadU16LE reads an unsigned 16-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 0]);
    * log(r.ReadU16LE()); // 1
    * ```
    */
    public ReadU16LE(): any | null {
        return null;
    }
    

    /**
    * ReadU16BE reads an unsigned 16-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 1]);
    * log(r.ReadU16BE()); // 1
    * ```
    */
    public ReadU16BE(): any | null {
        return null;
    }
    

    /**
    * ReadI16LE reads a signed 16-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([254, 255]);
    * log(r.ReadI16LE()); // -2
    * ```
    */
    public ReadI16LE(): any | null {
        return null;
    }
    

    /**
    * ReadI16BE reads a signed 16-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([255, 254]);
    * log(r.ReadI16BE()); // -2
    * ```
    */
    public ReadI16BE(): any | null {
        return null;
    }
    

    /**
    * ReadU32LE reads an unsigned 32-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 0, 0, 0]);
    * log(r.ReadU32LE()); // 1
    * ```
    */
    public ReadU32LE(): any | null {
        return null;
    }
    

    /**
    * ReadU32BE reads an unsigned 32-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 0, 0, 1]);
    * log(r.ReadU32BE()); // 1
    * ```
    */
    public ReadU32BE(): any | null {
        return null;
    }
    

    /**
    * ReadI32LE reads a signed 32-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([254, 255, 255, 255]);
    * log(r.ReadI32LE()); // -2
    * ```
    */
    public ReadI32LE(): any | null {
        return null;
    }
    

    /**
    * ReadI32BE reads a signed 32-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([255, 255, 255, 254]);
    * log(r.ReadI32BE()); // -2
    * ```
    */
    public ReadI32BE(): any | null {
        return null;
    }
    

    /**
    * ReadU64LE reads an unsigned 64-bit little endian integer. Values beyond
    * 2^53 are returned as BigInt.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([1, 0, 0, 0, 0, 0, 0, 0]);
    * log(r.ReadU64LE()); // 1
    * ```
    */
    public ReadU64LE(): any | null {
        return null;
    }
    

    /**
    * ReadU64BE reads an unsigned 64-bit big endian integer. Values beyond
    * 2^53 are returned as BigInt.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 0, 0, 0, 0, 0, 0, 1]);
    * log(r.ReadU64BE()); // 1
    * ```
    */
    public ReadU64BE(): any | null {
        return null;
    }
    

    /**
    * ReadI64LE reads a signed 64-bit little endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([255, 255, 255, 255, 255, 255, 255, 255]);
    * log(r.ReadI64LE()); // -1
    * ```
    */
    public ReadI64LE(): any | null {
        return null;
    }
    

    /**
    * ReadI64BE reads a signed 64-bit big endian integer.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([255, 255, 255, 255, 255, 255, 255, 255]);
    * log(r.ReadI64BE()); // -1
    * ```
    */
    public ReadI64BE(): any | null {
        return null;
    }
    

    /**
    * ReadF32LE reads a 32-bit little endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 0, 0xc0, 0x3f]);
    * log(r.ReadF32LE()); // 1.5
    * ```
    */
    public ReadF32LE(): any | null {
        return null;
    }
    

    /**
    * ReadF32BE reads a 32-bit big endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0x3f, 0xc0, 0, 0]);
    * log(r.ReadF32BE()); // 1.5
    * ```
    */
    public ReadF32BE(): any | null {
        return null;
    }
    

    /**
    * ReadF64LE reads a 64-bit little endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 0, 0, 0, 0, 0, 0xf8, 0x3f]);
    * log(r.ReadF64LE()); // 1.5
    * ```
    */
    public ReadF64LE(): any | null {
        return null;
    }
    

    /**
    * ReadF64BE reads a 64-bit big endian float.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
    * log(r.ReadF64BE()); // 1.5
    * ```
    */
    public ReadF64BE(): any | null {
        return null;
    }
    

    /**
    * ReadUvarint reads an unsigned LEB128 / protobuf varint.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0xac, 0x02]);
    * log(r.ReadUvarint()); // 300
    * ```
    */
    public ReadUvarint(): any | null {
        return null;
    }
    

    /**
    * ReadVarint reads a signed zigzag varint (protobuf sint64).
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0x01]);
    * log(r.ReadVarint()); // -1
    * ```
    */
    public ReadVarint(): any | null {
        return null;
    }
    

    /**
    * Unpack unpacks values with a struct format (see structs.Unpack) at the
    * current offset and advances past them.
    * @example
    * ```javascript
    * const bytes = require('nuclei/bytes');
    * const r = new bytes.Reader([0, 1, 0, 0, 0, 2]);
    * const [type, length] = r.Unpack('>HI');
    * ```
    */
    public Unpack(format: string): any[] | null {
        return null;
    }
    

}

