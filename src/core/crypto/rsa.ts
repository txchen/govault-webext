import { toBufferSource, zeroBytes } from "./bytes";
import {
  CryptoError,
  EncType,
  decryptBytes,
  parseEncString,
  symmetricKeyFromBytes,
  type SymmetricKey,
} from "./symmetric";

export type RsaOaepHash = "SHA-1" | "SHA-256";

export interface OrganizationKeyEntry {
  id: string;
  key?: string | null;
}

export async function decryptPrivateKey(
  protectedPrivateKey: string,
  userKey: SymmetricKey,
): Promise<Uint8Array<ArrayBuffer>> {
  const parsed = parseEncString(protectedPrivateKey);
  return decryptBytes(parsed, userKey);
}

export async function importRsaPrivateKey(
  pkcs8Der: Uint8Array,
  hash: RsaOaepHash,
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "pkcs8",
    toBufferSource(pkcs8Der),
    { name: "RSA-OAEP", hash },
    false,
    ["decrypt"],
  );
}

function hashForRsaEncType(type: EncType): RsaOaepHash {
  if (type === EncType.Rsa2048_OaepSha256_B64) {
    return "SHA-256";
  }
  if (type === EncType.Rsa2048_OaepSha1_B64) {
    return "SHA-1";
  }
  throw new CryptoError("UNSUPPORTED_ENC_TYPE", `Unsupported RSA encryption type: ${type}`);
}

async function unwrapOrgKeyWithCryptoKey(
  ct: Uint8Array<ArrayBuffer>,
  rsaKey: CryptoKey,
): Promise<SymmetricKey> {
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, rsaKey, ct);
  } catch {
    throw new CryptoError("DECRYPT_FAILED", "RSA-OAEP decryption failed");
  }
  const plainBytes = new Uint8Array(plainBuf);
  try {
    return symmetricKeyFromBytes(plainBytes);
  } finally {
    zeroBytes(plainBytes);
  }
}

export async function unwrapOrganizationKey(
  encryptedOrgKey: string,
  pkcs8Der: Uint8Array,
): Promise<SymmetricKey> {
  const parsed = parseEncString(encryptedOrgKey);
  const hash = hashForRsaEncType(parsed.type);
  const rsaKey = await importRsaPrivateKey(pkcs8Der, hash);
  return unwrapOrgKeyWithCryptoKey(parsed.ct, rsaKey);
}

export async function unwrapOrganizationKeys(
  protectedPrivateKey: string,
  organizations: ReadonlyArray<OrganizationKeyEntry>,
  userKey: SymmetricKey,
): Promise<Map<string, SymmetricKey>> {
  const pkcs8Der = await decryptPrivateKey(protectedPrivateKey, userKey);
  const importedKeys = new Map<RsaOaepHash, CryptoKey>();
  const result = new Map<string, SymmetricKey>();

  try {
    for (const org of organizations) {
      if (!org.key) {
        continue;
      }
      const parsed = parseEncString(org.key);
      const hash = hashForRsaEncType(parsed.type);
      let rsaKey = importedKeys.get(hash);
      if (!rsaKey) {
        rsaKey = await importRsaPrivateKey(pkcs8Der, hash);
        importedKeys.set(hash, rsaKey);
      }
      result.set(org.id, await unwrapOrgKeyWithCryptoKey(parsed.ct, rsaKey));
    }
    return result;
  } finally {
    zeroBytes(pkcs8Der);
  }
}
