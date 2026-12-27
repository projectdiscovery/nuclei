// JSON.stringify throws on BigInt values ("Do not know how to serialize a
// BigInt"), which 64-bit reads and unpacks return. Serialize them as decimal
// strings instead so results can be logged and exported. Non-enumerable, as a
// built-in method would be.
Object.defineProperty(BigInt.prototype, "toJSON", {
  value: function toJSON() {
    return this.toString();
  },
  writable: true,
  configurable: true,
  enumerable: false,
});
