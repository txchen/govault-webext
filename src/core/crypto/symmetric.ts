import {
  base64Decode,
  base64Encode,
  concatBytes,
  constantTimeEqual,
  toBufferSource,
  utf8Decode,
  utf8Encode,
  zeroBytes,
} from "./bytes";

export const EncType = {
  AesCbc256_B64: 0,
  AesCbc256_HmacSha256_B64: 2,
  Rsa2048_OaepSha256_B64: 3,
  Rsa2048_OaepSha1_B64: 4,
} as const;

export type EncType = (typeof EncType)[keyof typeof EncType];

export type CryptoErrorCode =
  | "INVALID_ENC_STRING"
  | "UNSUPPORTED_ENC_TYPE"
  | "INVALID_MAC"
  | "INVALID_KEY_LENGTH"
  | "INVALID_IV_LENGTH"
  | "DECRYPT_FAILED"
  | "UNSUPPORTED_V2_CIPHER"
  | "MISSING_ORG_KEY";

export class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, message: string) {
    super(message);
    this.name = "CryptoError";
    this.code = code;
  }
}

export interface SymmetricKey {
  readonly enc: Uint8Array<ArrayBuffer>;
  readonly mac: Uint8Array<ArrayBuffer>;
}

export interface EncString {
  type: EncType;
  iv?: Uint8Array<ArrayBuffer>;
  ct: Uint8Array<ArrayBuffer>;
  mac?: Uint8Array<ArrayBuffer>;
}

export function symmetricKeyFromBytes(raw: Uint8Array): SymmetricKey {
  if (raw.byteLength !== 64) {
    throw new CryptoError("INVALID_KEY_LENGTH", "Symmetric key must be 64 bytes");
  }
  const enc = new Uint8Array(new ArrayBuffer(32));
  const mac = new Uint8Array(new ArrayBuffer(32));
  enc.set(raw.subarray(0, 32));
  mac.set(raw.subarray(32, 64));
  return { enc, mac };
}

export function symmetricKeyToBytes(key: SymmetricKey): Uint8Array<ArrayBuffer> {
  validateSymmetricKey(key);
  return concatBytes(key.enc, key.mac);
}

export function generateSymmetricKey(): SymmetricKey {
  const raw = new Uint8Array(new ArrayBuffer(64));
  crypto.getRandomValues(raw);
  try {
    return symmetricKeyFromBytes(raw);
  } finally {
    zeroBytes(raw);
  }
}

export function zeroSymmetricKey(key: SymmetricKey): void {
  zeroBytes(key.enc);
  zeroBytes(key.mac);
}

function validateSymmetricKey(key: SymmetricKey): void {
  if (key.enc.byteLength !== 32 || key.mac.byteLength !== 32) {
    throw new CryptoError("INVALID_KEY_LENGTH", "Symmetric key enc and mac must be 32 bytes each");
  }
}

function decodeBase64Field(value: string, fieldName: string): Uint8Array<ArrayBuffer> {
  try {
    return base64Decode(value);
  } catch {
    throw new CryptoError("INVALID_ENC_STRING", `Invalid base64 in ${fieldName}`);
  }
}

export function parseEncString(value: string): EncString {
  const dotIndex = value.indexOf(".");
  if (dotIndex <= 0 || dotIndex === value.length - 1) {
    throw new CryptoError("INVALID_ENC_STRING", "Encrypted string must start with a numeric type");
  }

  const typePrefix = value.slice(0, dotIndex);
  if (!/^\d+$/.test(typePrefix)) {
    throw new CryptoError("INVALID_ENC_STRING", "Encrypted string type must be a non-negative integer");
  }

  const encType = Number(typePrefix);
  const parts = value.slice(dotIndex + 1).split("|");

  if (encType === EncType.AesCbc256_B64) {
    if (parts.length !== 2) {
      throw new CryptoError("INVALID_ENC_STRING", "Type 0 encrypted string must have 2 parts");
    }
    const iv = decodeBase64Field(parts[0]!, "iv");
    const ct = decodeBase64Field(parts[1]!, "ct");
    if (iv.byteLength !== 16) {
      throw new CryptoError("INVALID_IV_LENGTH", "IV must be 16 bytes");
    }
    if (ct.byteLength === 0) {
      throw new CryptoError("INVALID_ENC_STRING", "Ciphertext must not be empty");
    }
    return { type: EncType.AesCbc256_B64, iv, ct };
  }

  if (encType === EncType.AesCbc256_HmacSha256_B64) {
    if (parts.length !== 3) {
      throw new CryptoError("INVALID_ENC_STRING", "Type 2 encrypted string must have 3 parts");
    }
    const iv = decodeBase64Field(parts[0]!, "iv");
    const ct = decodeBase64Field(parts[1]!, "ct");
    const mac = decodeBase64Field(parts[2]!, "mac");
    if (iv.byteLength !== 16) {
      throw new CryptoError("INVALID_IV_LENGTH", "IV must be 16 bytes");
    }
    if (ct.byteLength === 0) {
      throw new CryptoError("INVALID_ENC_STRING", "Ciphertext must not be empty");
    }
    if (mac.byteLength !== 32) {
      throw new CryptoError("INVALID_ENC_STRING", "MAC must be 32 bytes");
    }
    return { type: EncType.AesCbc256_HmacSha256_B64, iv, ct, mac };
  }

  if (
    encType === EncType.Rsa2048_OaepSha256_B64 ||
    encType === EncType.Rsa2048_OaepSha1_B64
  ) {
    if (parts.length !== 1) {
      throw new CryptoError("INVALID_ENC_STRING", `Type ${encType} encrypted string must have 1 part`);
    }
    const ct = decodeBase64Field(parts[0]!, "ct");
    if (ct.byteLength === 0) {
      throw new CryptoError("INVALID_ENC_STRING", "Ciphertext must not be empty");
    }
    return { type: encType, ct };
  }

  throw new CryptoError("UNSUPPORTED_ENC_TYPE", `Unsupported encryption type: ${encType}`);
}

export function formatEncString(enc: EncString): string {
  if (enc.type === EncType.AesCbc256_HmacSha256_B64) {
    if (!enc.iv || !enc.mac) {
      throw new CryptoError("INVALID_ENC_STRING", "Type 2 encrypted string requires iv and mac");
    }
    return `${enc.type}.${base64Encode(enc.iv)}|${base64Encode(enc.ct)}|${base64Encode(enc.mac)}`;
  }

  if (enc.type === EncType.AesCbc256_B64) {
    if (!enc.iv) {
      throw new CryptoError("INVALID_ENC_STRING", "Type 0 encrypted string requires iv");
    }
    return `${enc.type}.${base64Encode(enc.iv)}|${base64Encode(enc.ct)}`;
  }

  if (
    enc.type === EncType.Rsa2048_OaepSha256_B64 ||
    enc.type === EncType.Rsa2048_OaepSha1_B64
  ) {
    return `${enc.type}.${base64Encode(enc.ct)}`;
  }

  throw new CryptoError("UNSUPPORTED_ENC_TYPE", `Unsupported encryption type: ${String(enc.type)}`);
}

async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    toBufferSource(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", hmacKey, toBufferSource(data));
  return new Uint8Array(sig);
}

// Single-block RFC 5869 HKDF-Expand without HKDF-Extract; Web Crypto HKDF always runs Extract first.
async function hkdfExpandSingleBlock(
  prk: Uint8Array,
  info: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const infoBytes = utf8Encode(info);
  const blockInput = concatBytes(infoBytes, new Uint8Array([0x01]));
  return hmacSha256(prk, blockInput);
}

export async function stretchMasterKey(masterKey: Uint8Array): Promise<SymmetricKey> {
  if (masterKey.byteLength !== 32) {
    throw new CryptoError("INVALID_KEY_LENGTH", "Master key must be 32 bytes");
  }
  const [enc, mac] = await Promise.all([
    hkdfExpandSingleBlock(masterKey, "enc"),
    hkdfExpandSingleBlock(masterKey, "mac"),
  ]);
  return { enc, mac };
}

export async function encryptBytesWithIv(
  plaintext: Uint8Array,
  iv: Uint8Array,
  key: SymmetricKey,
): Promise<EncString> {
  validateSymmetricKey(key);
  if (iv.byteLength !== 16) {
    throw new CryptoError("INVALID_IV_LENGTH", "IV must be 16 bytes");
  }

  const ivCopy = new Uint8Array(new ArrayBuffer(16));
  ivCopy.set(iv);

  const aesKey = await crypto.subtle.importKey(
    "raw",
    key.enc,
    { name: "AES-CBC" },
    false,
    ["encrypt"],
  );
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-CBC", iv: ivCopy },
    aesKey,
    toBufferSource(plaintext),
  );
  const ct = new Uint8Array(ctBuf);
  const mac = await hmacSha256(key.mac, concatBytes(ivCopy, ct));

  return {
    type: EncType.AesCbc256_HmacSha256_B64,
    iv: ivCopy,
    ct,
    mac,
  };
}

export async function encryptBytes(
  plaintext: Uint8Array,
  key: SymmetricKey,
): Promise<EncString> {
  const iv = new Uint8Array(new ArrayBuffer(16));
  crypto.getRandomValues(iv);
  return encryptBytesWithIv(plaintext, iv, key);
}

export async function encryptString(plaintext: string, key: SymmetricKey): Promise<string> {
  const enc = await encryptBytes(utf8Encode(plaintext), key);
  return formatEncString(enc);
}

async function aesCbcDecrypt(
  ct: Uint8Array,
  iv: Uint8Array,
  encKey: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const aesKey = await crypto.subtle.importKey(
    "raw",
    toBufferSource(encKey),
    { name: "AES-CBC" },
    false,
    ["decrypt"],
  );
  try {
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-CBC", iv: toBufferSource(iv) },
      aesKey,
      toBufferSource(ct),
    );
    return new Uint8Array(plainBuf);
  } catch {
    throw new CryptoError("DECRYPT_FAILED", "AES-CBC decryption failed");
  }
}

export async function decryptBytes(
  enc: EncString,
  key: SymmetricKey,
): Promise<Uint8Array<ArrayBuffer>> {
  if (enc.type !== EncType.AesCbc256_HmacSha256_B64) {
    throw new CryptoError(
      "UNSUPPORTED_ENC_TYPE",
      `Unsupported symmetric encryption type: ${enc.type}`,
    );
  }
  validateSymmetricKey(key);
  if (!enc.iv || enc.iv.byteLength !== 16) {
    throw new CryptoError("INVALID_IV_LENGTH", "IV must be 16 bytes");
  }
  if (!enc.mac || enc.mac.byteLength !== 32) {
    throw new CryptoError("INVALID_ENC_STRING", "MAC must be 32 bytes");
  }

  const expectedMac = await hmacSha256(key.mac, concatBytes(enc.iv, enc.ct));
  if (!constantTimeEqual(expectedMac, enc.mac)) {
    throw new CryptoError("INVALID_MAC", "MAC verification failed");
  }

  return aesCbcDecrypt(enc.ct, enc.iv, key.enc);
}

export async function decryptString(encStr: string, key: SymmetricKey): Promise<string> {
  const parsed = parseEncString(encStr);
  const plain = await decryptBytes(parsed, key);
  return utf8Decode(plain);
}

export async function decryptUserKey(
  protectedKey: string,
  masterKey: Uint8Array,
): Promise<SymmetricKey> {
  if (masterKey.byteLength !== 32) {
    throw new CryptoError("INVALID_KEY_LENGTH", "Master key must be 32 bytes");
  }

  const parsed = parseEncString(protectedKey);

  if (parsed.type === EncType.AesCbc256_HmacSha256_B64) {
    const stretched = await stretchMasterKey(masterKey);
    try {
      const rawUserKey = await decryptBytes(parsed, stretched);
      try {
        return symmetricKeyFromBytes(rawUserKey);
      } finally {
        zeroBytes(rawUserKey);
      }
    } finally {
      zeroSymmetricKey(stretched);
    }
  }

  // Legacy Type 0 accounts encrypt the user key directly with raw masterKey (no HKDF stretch).
  if (parsed.type === EncType.AesCbc256_B64) {
    const rawUserKey = await aesCbcDecrypt(parsed.ct, parsed.iv!, masterKey);
    try {
      return symmetricKeyFromBytes(rawUserKey);
    } finally {
      zeroBytes(rawUserKey);
    }
  }

  throw new CryptoError(
    "UNSUPPORTED_ENC_TYPE",
    `Unsupported user key encryption type: ${parsed.type}`,
  );
}
