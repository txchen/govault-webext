import { concatBytes, utf8Encode } from "../crypto/bytes";

export type CborKey = number | string;

export type CborValue =
  | number
  | Uint8Array
  | string
  | ReadonlyMap<CborKey, CborValue>
  | { readonly [key: string]: CborValue };

function encodeUintHeader(majorType: number, value: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(value) || value < 0 || value > Number.MAX_SAFE_INTEGER) {
    throw new RangeError(`CBOR integer out of range: ${value}`);
  }
  const major = majorType << 5;
  if (value <= 23) {
    return new Uint8Array([major | value]);
  }
  if (value <= 0xff) {
    return new Uint8Array([major | 24, value]);
  }
  if (value <= 0xffff) {
    const out = new Uint8Array(3);
    out[0] = major | 25;
    out[1] = (value >>> 8) & 0xff;
    out[2] = value & 0xff;
    return out;
  }
  if (value <= 0xffffffff) {
    const out = new Uint8Array(5);
    out[0] = major | 26;
    const view = new DataView(out.buffer);
    view.setUint32(1, value, false);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = major | 27;
  const view = new DataView(out.buffer);
  view.setBigUint64(1, BigInt(value), false);
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const minLen = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < minLen; i++) {
    const diff = a[i]! - b[i]!;
    if (diff !== 0) {
      return diff;
    }
  }
  return a.byteLength - b.byteLength;
}

function encodeMapEntries(entries: ReadonlyArray<readonly [CborKey, CborValue]>): Uint8Array<ArrayBuffer> {
  const encoded = entries.map(([key, val]) => ({
    keyBytes: encodeCbor(key),
    valBytes: encodeCbor(val),
  }));
  encoded.sort((a, b) => compareBytes(a.keyBytes, b.keyBytes));

  const parts: Uint8Array[] = [encodeUintHeader(5, encoded.length)];
  for (const item of encoded) {
    parts.push(item.keyBytes, item.valBytes);
  }
  return concatBytes(...parts);
}

export function encodeCbor(value: CborValue): Uint8Array<ArrayBuffer> {
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new RangeError(`CBOR only supports integers, received: ${value}`);
    }
    if (value >= 0) {
      return encodeUintHeader(0, value);
    }
    return encodeUintHeader(1, -1 - value);
  }

  if (value instanceof Uint8Array) {
    return concatBytes(encodeUintHeader(2, value.byteLength), value);
  }

  if (typeof value === "string") {
    const utf8 = utf8Encode(value);
    return concatBytes(encodeUintHeader(3, utf8.byteLength), utf8);
  }

  if (value instanceof Map) {
    const entries: Array<[CborKey, CborValue]> = [];
    for (const [k, v] of value.entries()) {
      entries.push([k, v]);
    }
    return encodeMapEntries(entries);
  }

  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value) as Array<[string, CborValue]>;
    return encodeMapEntries(entries);
  }

  throw new TypeError("Unsupported CBOR value type.");
}
