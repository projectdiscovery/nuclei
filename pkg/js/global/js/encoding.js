// TextEncoder encodes strings as UTF-8 bytes (WHATWG Encoding API subset).
(function () {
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

// TextDecoder decodes UTF-8 or UTF-16 bytes into a string (WHATWG Encoding
// API subset). Invalid sequences are replaced with U+FFFD and a leading byte
// order mark is skipped. Use bytes.ToString(data, 'latin1') to turn binary
// data into a string losslessly.
const textDecoderLabels = {
  "utf-8": "utf-8",
  "utf8": "utf-8",
  "unicode-1-1-utf-8": "utf-8",
  "utf-16le": "utf-16le",
  "utf-16": "utf-16le",
  "ucs-2": "utf-16le",
  "unicode": "utf-16le",
  "csunicode": "utf-16le",
  "iso-10646-ucs-2": "utf-16le",
  "unicodefeff": "utf-16le",
  "utf-16be": "utf-16be",
  "unicodefffe": "utf-16be",
};

globalThis.TextDecoder = class TextDecoder {
  #encoding;

  constructor(label) {
    const normalized = label === undefined ? "utf-8" : String(label).trim().toLowerCase();
    // own properties only: inherited names such as "constructor" are not labels
    const encoding = Object.prototype.hasOwnProperty.call(textDecoderLabels, normalized) ? textDecoderLabels[normalized] : undefined;
    if (encoding === undefined) {
      throw new RangeError(
        "TextDecoder: unsupported encoding '" + label + "' (supported: utf-8, utf-16le, utf-16be; use bytes.ToString(data, 'latin1') for binary data)"
      );
    }
    this.#encoding = encoding;
  }

  get encoding() {
    return this.#encoding;
  }

  // decode returns input (Uint8Array, ArrayBuffer, DataView or number[]) decoded as text.
  decode(input) {
    if (input === undefined) {
      return "";
    }
    const bytes = require("nuclei/bytes");
    if (this.#encoding === "utf-8") {
      let text = bytes.ToString(input, "utf8");
      return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
    }
    const data = bytes.Concat(input);
    const odd = data.length % 2 === 1;
    let text = bytes.ToString(odd ? data.subarray(0, data.length - 1) : data, this.#encoding === "utf-16le" ? "utf16le" : "utf16be");
    if (text.charCodeAt(0) === 0xfeff) {
      text = text.slice(1);
    }
    return odd ? text + "\ufffd" : text;
  }
};
})();
