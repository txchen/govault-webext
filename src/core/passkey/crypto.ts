import {
  base64Decode,
  base64Encode,
  concatBytes,
  toBufferSource,
  utf8Encode,
  zeroBytes,
} from "../crypto/bytes";
import type { CipherFido2CredentialWire } from "../crypto/cipher";
import { encodeCbor, type CborKey, type CborValue } from "./cbor";
import type {
  PasskeyAssertResponsePayload,
  PasskeyCreateResponsePayload,
} from "./types";

export const COSE_ALG_ES256 = -7;

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;

export const AUTH_DATA_FLAGS_CREATE = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT;
export const AUTH_DATA_FLAGS_GET = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS;

const ZERO_AAGUID = new Uint8Array(16);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(value: string): Uint8Array<ArrayBuffer> {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (normalized.length % 4)) % 4;
  return base64Decode(normalized + "=".repeat(pad));
}

export function decodeFlexibleBase64(value: string): Uint8Array<ArrayBuffer> {
  return base64UrlDecode(value.trim());
}

export function generateCredentialUuid(): string {
  if (typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  return uuidBytesToString(bytes);
}

export function uuidBytesToString(bytes: Uint8Array): string {
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function uuidStringToBytes(uuid: string): Uint8Array<ArrayBuffer> {
  const hex = uuid.replace(/-/g, "");
  const out = new Uint8Array(new ArrayBuffer(16));
  for (let i = 0; i < 16; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function credentialIdToRawBytes(credentialId: string): Uint8Array<ArrayBuffer> {
  const trimmed = credentialId.trim();
  if (UUID_RE.test(trimmed)) {
    return uuidStringToBytes(trimmed);
  }
  return decodeFlexibleBase64(trimmed);
}

export function credentialIdToWebAuthnId(credentialId: string): string {
  return base64UrlEncode(credentialIdToRawBytes(credentialId));
}

export function leftPad32(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.byteLength === 32) {
    return toBufferSource(bytes);
  }
  if (bytes.byteLength > 32) {
    throw new RangeError(`EC coordinate exceeds 32 bytes: ${bytes.byteLength}`);
  }
  const out = new Uint8Array(new ArrayBuffer(32));
  out.set(bytes, 32 - bytes.byteLength);
  return out;
}

export function encodeCoseP256PublicKey(
  xBytes32: Uint8Array,
  yBytes32: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const map = new Map<CborKey, CborValue>([
    [1, 2],
    [3, COSE_ALG_ES256],
    [-1, 1],
    [-2, leftPad32(xBytes32)],
    [-3, leftPad32(yBytes32)],
  ]);
  return encodeCbor(map);
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await crypto.subtle.digest("SHA-256", toBufferSource(bytes));
  return new Uint8Array(digest);
}

export function buildClientDataJson(
  type: "webauthn.create" | "webauthn.get",
  challengeBase64Url: string,
  origin: string,
): Uint8Array<ArrayBuffer> {
  const json = JSON.stringify({
    type,
    challenge: challengeBase64Url,
    origin,
    crossOrigin: false,
  });
  return utf8Encode(json);
}

export async function buildAuthenticatorData(params: {
  rpId: string;
  flags: number;
  signCount: number;
  attestedCredential?: {
    credentialIdBytes: Uint8Array;
    cosePublicKey: Uint8Array;
  };
}): Promise<Uint8Array<ArrayBuffer>> {
  const rpIdHash = await sha256(utf8Encode(params.rpId));
  const header = new Uint8Array(new ArrayBuffer(37));
  header.set(rpIdHash, 0);
  header[32] = params.flags & 0xff;
  const view = new DataView(header.buffer);
  view.setUint32(33, params.signCount >>> 0, false);

  if (!params.attestedCredential) {
    return header;
  }

  const { credentialIdBytes, cosePublicKey } = params.attestedCredential;
  const idLen = new Uint8Array(2);
  new DataView(idLen.buffer).setUint16(0, credentialIdBytes.byteLength, false);

  return concatBytes(header, ZERO_AAGUID, idLen, credentialIdBytes, cosePublicKey);
}

export function buildAttestationObject(
  authData: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return encodeCbor({
    fmt: "none",
    attStmt: {},
    authData,
  });
}

function encodeDerInteger(component: Uint8Array): Uint8Array<ArrayBuffer> {
  let start = 0;
  while (start < component.byteLength - 1 && component[start] === 0) {
    start++;
  }
  const trimmed = component.subarray(start);
  const needsZeroPad = (trimmed[0]! & 0x80) !== 0;
  const len = trimmed.byteLength + (needsZeroPad ? 1 : 0);
  const out = new Uint8Array(new ArrayBuffer(2 + len));
  out[0] = 0x02;
  out[1] = len;
  if (needsZeroPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

function isAllZero(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] !== 0) {
      return false;
    }
  }
  return true;
}

export function p1363ToDer(rawSig: Uint8Array): Uint8Array<ArrayBuffer> {
  if (rawSig.byteLength !== 64) {
    throw new RangeError(`Expected 64-byte P-256 P1363 signature, received ${rawSig.byteLength}`);
  }
  const r = rawSig.subarray(0, 32);
  const s = rawSig.subarray(32, 64);
  if (isAllZero(r) || isAllZero(s)) {
    throw new RangeError("ECDSA signature component cannot be zero.");
  }
  const rDer = encodeDerInteger(r);
  const sDer = encodeDerInteger(s);
  const seqLen = rDer.byteLength + sDer.byteLength;
  const out = new Uint8Array(new ArrayBuffer(2 + seqLen));
  out[0] = 0x30;
  out[1] = seqLen;
  out.set(rDer, 2);
  out.set(sDer, 2 + rDer.byteLength);
  return out;
}

export function parseStoredCounter(counter: string | null | undefined): number {
  if (!counter) {
    return 0;
  }
  const parsed = Number.parseInt(counter.trim(), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return 0;
  }
  return parsed >>> 0;
}

export interface GeneratedPasskeyResult {
  credential: CipherFido2CredentialWire;
  response: PasskeyCreateResponsePayload;
}

export async function generatePasskeyCredential(input: {
  rpId: string;
  rpName: string;
  origin: string;
  challenge: string;
  userHandleBase64Url: string;
  userName: string;
  userDisplayName: string;
  discoverable: boolean;
  credProps?: boolean;
  now?: number;
}): Promise<GeneratedPasskeyResult> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );

  const pkcs8Buffer = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);
  const pkcs8Bytes = new Uint8Array(pkcs8Buffer);
  let keyValue: string;
  try {
    keyValue = base64UrlEncode(pkcs8Bytes);
  } finally {
    zeroBytes(pkcs8Bytes);
  }

  const spkiBuffer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
  const spkiBytes = new Uint8Array(spkiBuffer);

  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  if (!jwk.x || !jwk.y) {
    throw new Error("Exported P-256 public key is missing coordinates.");
  }
  const xBytes = leftPad32(base64UrlDecode(jwk.x));
  const yBytes = leftPad32(base64UrlDecode(jwk.y));
  const cosePublicKey = encodeCoseP256PublicKey(xBytes, yBytes);

  const credentialUuid = generateCredentialUuid();
  const credentialIdBytes = uuidStringToBytes(credentialUuid);
  const credentialIdWebAuthn = base64UrlEncode(credentialIdBytes);

  const userHandleBytes = base64UrlDecode(input.userHandleBase64Url);
  const storedUserHandle = base64Encode(userHandleBytes);

  const authData = await buildAuthenticatorData({
    rpId: input.rpId,
    flags: AUTH_DATA_FLAGS_CREATE,
    signCount: 0,
    attestedCredential: {
      credentialIdBytes,
      cosePublicKey,
    },
  });
  const attestationObject = buildAttestationObject(authData);
  const clientDataJSON = buildClientDataJson("webauthn.create", input.challenge, input.origin);

  const creationDate = new Date(input.now ?? Date.now()).toISOString();

  const credential: CipherFido2CredentialWire = {
    credentialId: credentialUuid,
    keyType: "public-key",
    keyAlgorithm: "ECDSA",
    keyCurve: "P-256",
    keyValue,
    rpId: input.rpId,
    rpName: input.rpName || input.rpId,
    userHandle: storedUserHandle,
    userName: input.userName || null,
    userDisplayName: input.userDisplayName || null,
    counter: "0",
    discoverable: input.discoverable ? "true" : "false",
    creationDate,
  };

  const response: PasskeyCreateResponsePayload = {
    id: credentialIdWebAuthn,
    rawId: credentialIdWebAuthn,
    clientDataJSON: base64UrlEncode(clientDataJSON),
    attestationObject: base64UrlEncode(attestationObject),
    authenticatorData: base64UrlEncode(authData),
    publicKey: base64UrlEncode(spkiBytes),
    publicKeyAlgorithm: COSE_ALG_ES256,
    transports: ["internal", "hybrid"],
    ...(input.credProps ? { credPropsRk: input.discoverable } : {}),
  };

  return { credential, response };
}

export async function signPasskeyAssertion(input: {
  credential: CipherFido2CredentialWire;
  rpId: string;
  origin: string;
  challenge: string;
}): Promise<PasskeyAssertResponsePayload> {
  const { credential } = input;
  if (!credential.keyValue || !credential.credentialId) {
    throw new Error("Passkey is missing required key material.");
  }

  const pkcs8Bytes = decodeFlexibleBase64(credential.keyValue);
  let privateKey: CryptoKey;
  try {
    privateKey = await crypto.subtle.importKey(
      "pkcs8",
      toBufferSource(pkcs8Bytes),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  } finally {
    zeroBytes(pkcs8Bytes);
  }

  const signCount = parseStoredCounter(credential.counter);
  const authData = await buildAuthenticatorData({
    rpId: input.rpId,
    flags: AUTH_DATA_FLAGS_GET,
    signCount,
  });
  const clientDataJSON = buildClientDataJson("webauthn.get", input.challenge, input.origin);
  const clientDataHash = await sha256(clientDataJSON);
  const signedInput = concatBytes(authData, clientDataHash);

  const rawSigBuffer = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    toBufferSource(signedInput),
  );
  const derSignature = p1363ToDer(new Uint8Array(rawSigBuffer));

  const webAuthnId = credentialIdToWebAuthnId(credential.credentialId);
  let userHandle: string | null = null;
  if (typeof credential.userHandle === "string" && credential.userHandle.trim().length > 0) {
    userHandle = base64UrlEncode(decodeFlexibleBase64(credential.userHandle));
  }

  return {
    id: webAuthnId,
    rawId: webAuthnId,
    clientDataJSON: base64UrlEncode(clientDataJSON),
    authenticatorData: base64UrlEncode(authData),
    signature: base64UrlEncode(derSignature),
    userHandle,
  };
}
