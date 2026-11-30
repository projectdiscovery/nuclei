// TextEncoder encodes strings as UTF-8 bytes (WHATWG Encoding API subset).
globalThis.TextEncoder = class TextEncoder {
  get encoding() {
    return "utf-8";
  }

  // encode returns the UTF-8 bytes of input as a Uint8Array.
  encode(input) {
    if (input === undefined) {
      return new Uint8Array(0);
    }
    return require("nuclei/bytes").FromString(String(input), "utf8");
  }
};

// TextDecoder decodes UTF-8 bytes into a string (WHATWG Encoding API subset).
// Invalid sequences are replaced with U+FFFD. Only UTF-8 is supported; use
// bytes.ToString(data, 'latin1') to turn binary data into a string losslessly.
globalThis.TextDecoder = class TextDecoder {
  constructor(label) {
    const normalized = label === undefined ? "utf-8" : String(label).trim().toLowerCase();
    if (normalized !== "utf-8" && normalized !== "utf8" && normalized !== "unicode-1-1-utf-8") {
      throw new RangeError(
        "TextDecoder: unsupported encoding '" + label + "' (only utf-8 is supported; use bytes.ToString(data, 'latin1') for binary data)"
      );
    }
  }

  get encoding() {
    return "utf-8";
  }

  // decode returns input (Uint8Array, ArrayBuffer, DataView or number[]) decoded as UTF-8.
  decode(input) {
    if (input === undefined) {
      return "";
    }
    return require("nuclei/bytes").ToString(input, "utf8");
  }
};
