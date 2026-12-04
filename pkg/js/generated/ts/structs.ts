

/**
 * CalcSize returns the number of bytes the given format packs to.
 * @example
 * ```javascript
 * const structs = require('nuclei/structs');
 * const size = structs.CalcSize('>HI'); // 6
 * ```
 */
export function CalcSize(format: string): number | null {
    return null;
}



/**
 * Pack returns a Uint8Array containing values packed according to the given
 * format (see https://docs.python.org/3/library/struct.html).
 * Format: a byte order marker (< little endian, the default; > or ! big
 * endian) followed by fields, each optionally prefixed with a count:
 * x pad, c char, b/B int8/uint8, ? bool, h/H int16/uint16, i/I and l/L
 * int32/uint32, q/Q int64/uint64, f float32, d float64, Ns N-byte string,
 * Np pascal string. Values may be a single value or an array of values.
 * 64-bit values beyond 2^53 must be passed as BigInt.
 * @example
 * ```javascript
 * const structs = require('nuclei/structs');
 * const packed = structs.Pack('>HI', [1, 0xdeadbeef]);
 * ```
 * @example
 * ```javascript
 * const structs = require('nuclei/structs');
 * const header = structs.Pack('<4sIQ', ['SMB2', 64, 0xfffffffffffffffen]);
 * ```
 */
export function Pack(format: string, values: any): Uint8Array | null {
    return null;
}



/**
 * StructsCalcSize returns the number of bytes the given format packs to.
 * It is kept for compatibility; use CalcSize.
 * @example
 * ```javascript
 * const structs = require('nuclei/structs');
 * const size = structs.StructsCalcSize('H');
 * ```
 */
export function StructsCalcSize(format: string): number | null {
    return null;
}



/**
 * Unpack unpacks data according to the given format and returns an array of
 * values. Data may be longer than the format; extra bytes are ignored.
 * Integers outside the safe javascript range are returned as BigInt and
 * c, s and p fields are returned as Uint8Array.
 * @example
 * ```javascript
 * const structs = require('nuclei/structs');
 * const [length, type] = structs.Unpack('>IH', [0, 0, 0, 16, 0, 1]);
 * ```
 */
export function Unpack(format: string, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): any[] | null {
    return null;
}



/**
 * UnpackFrom unpacks data according to the given format starting at offset.
 * @example
 * ```javascript
 * const structs = require('nuclei/structs');
 * const [type] = structs.UnpackFrom('>H', response, 4);
 * ```
 */
export function UnpackFrom(format: string, data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, offset: number): any[] | null {
    return null;
}

