import { zeroBytes } from "./bytes";
import {
  CryptoError,
  decryptBytes,
  decryptString,
  encryptString,
  parseEncString,
  symmetricKeyFromBytes,
  zeroSymmetricKey,
  type SymmetricKey,
} from "./symmetric";

export const CipherType = {
  Login: 1,
  SecureNote: 2,
  Card: 3,
  Identity: 4,
  SshKey: 5,
  BankAccount: 6,
  DriversLicense: 7,
  Passport: 8,
} as const;

export type CipherType = (typeof CipherType)[keyof typeof CipherType];

export interface CipherUriWire {
  uri?: string | null;
  match?: number | null;
  [key: string]: unknown;
}

export interface CipherFido2CredentialWire {
  credentialId?: string | null;
  keyType?: string | null;
  keyAlgorithm?: string | null;
  keyCurve?: string | null;
  keyValue?: string | null;
  rpId?: string | null;
  rpName?: string | null;
  userHandle?: string | null;
  userName?: string | null;
  userDisplayName?: string | null;
  counter?: string | null;
  discoverable?: string | null;
  creationDate?: string | null;
  [key: string]: unknown;
}

export interface CipherLoginWire {
  username?: string | null;
  password?: string | null;
  totp?: string | null;
  uris?: CipherUriWire[] | null;
  fido2Credentials?: CipherFido2CredentialWire[] | null;
  passwordRevisionDate?: string | null;
  [key: string]: unknown;
}

export interface CipherSecureNoteWire {
  type?: number;
  [key: string]: unknown;
}

export interface CipherCardWire {
  cardholderName?: string | null;
  brand?: string | null;
  number?: string | null;
  expMonth?: string | null;
  expYear?: string | null;
  code?: string | null;
  [key: string]: unknown;
}

export interface CipherIdentityWire {
  title?: string | null;
  firstName?: string | null;
  middleName?: string | null;
  lastName?: string | null;
  address1?: string | null;
  address2?: string | null;
  address3?: string | null;
  city?: string | null;
  state?: string | null;
  postalCode?: string | null;
  country?: string | null;
  company?: string | null;
  email?: string | null;
  phone?: string | null;
  ssn?: string | null;
  username?: string | null;
  passportNumber?: string | null;
  licenseNumber?: string | null;
  [key: string]: unknown;
}

export interface CipherSshKeyWire {
  privateKey?: string | null;
  publicKey?: string | null;
  keyFingerprint?: string | null;
  [key: string]: unknown;
}

export interface CipherFieldWire {
  name?: string | null;
  value?: string | null;
  type?: number;
  linkedId?: number | null;
  [key: string]: unknown;
}

export interface CipherPasswordHistoryWire {
  password?: string | null;
  lastUsedDate?: string | null;
  [key: string]: unknown;
}

export interface CipherRecord {
  id: string;
  type: number;
  folderId?: string | null;
  organizationId?: string | null;
  favorite?: boolean;
  reprompt?: number;
  key?: string | null;
  name?: string | null;
  notes?: string | null;
  data?: unknown;
  revisionDate?: string | null;
  creationDate?: string | null;
  deletedDate?: string | null;
  archivedDate?: string | null;
  login?: CipherLoginWire | null;
  secureNote?: CipherSecureNoteWire | null;
  card?: CipherCardWire | null;
  identity?: CipherIdentityWire | null;
  sshKey?: CipherSshKeyWire | null;
  fields?: CipherFieldWire[] | null;
  passwordHistory?: CipherPasswordHistoryWire[] | null;
  [key: string]: unknown;
}

export interface FolderRecord {
  id: string;
  name?: string | null;
  [key: string]: unknown;
}

export type SkipReason = "unsupported_v2_blob" | "missing_org_key";

export interface SkippedCipher {
  id: string;
  reason: SkipReason;
}

export interface DecryptCiphersResult {
  ciphers: CipherRecord[];
  skipped: SkippedCipher[];
}

const LOGIN_ENCRYPTED_FIELDS = ["username", "password", "totp"] as const;

const FIDO2_ENCRYPTED_FIELDS = [
  "credentialId",
  "keyType",
  "keyAlgorithm",
  "keyCurve",
  "keyValue",
  "rpId",
  "rpName",
  "userHandle",
  "userName",
  "userDisplayName",
  "counter",
  "discoverable",
] as const;

const CARD_ENCRYPTED_FIELDS = [
  "cardholderName",
  "brand",
  "number",
  "expMonth",
  "expYear",
  "code",
] as const;

const IDENTITY_ENCRYPTED_FIELDS = [
  "title",
  "firstName",
  "middleName",
  "lastName",
  "address1",
  "address2",
  "address3",
  "city",
  "state",
  "postalCode",
  "country",
  "company",
  "email",
  "phone",
  "ssn",
  "username",
  "passportNumber",
  "licenseNumber",
] as const;

const SSH_KEY_ENCRYPTED_FIELDS = ["privateKey", "publicKey", "keyFingerprint"] as const;

const FIELD_ENCRYPTED_FIELDS = ["name", "value"] as const;

export function isUnsupportedV2Cipher(cipher: CipherRecord): boolean {
  if (typeof cipher.data !== "string") {
    return false;
  }
  const trimmed = cipher.data.trim();
  // Bitwarden Cloud returns a legacy JSON-encoded `data` string alongside v1 fields on cipher responses.
  if (trimmed.length === 0 || trimmed.startsWith("{")) {
    return false;
  }
  return true;
}

type StringTransform = (value: string) => Promise<string>;

async function transformObjectFields<T extends Record<string, unknown>>(
  obj: T,
  fieldNames: readonly string[],
  transform: StringTransform,
): Promise<T> {
  const result: Record<string, unknown> = { ...obj };
  for (const fieldName of fieldNames) {
    const val = obj[fieldName];
    if (typeof val === "string") {
      result[fieldName] = await transform(val);
    }
  }
  return result as T;
}

async function resolveCipherKey(
  cipher: CipherRecord,
  userKey: SymmetricKey,
  orgKeys?: ReadonlyMap<string, SymmetricKey>,
): Promise<{ key: SymmetricKey; owned: boolean }> {
  let baseKey = userKey;
  if (cipher.organizationId) {
    const orgKey = orgKeys?.get(cipher.organizationId);
    if (!orgKey) {
      throw new CryptoError(
        "MISSING_ORG_KEY",
        `Missing organization key for organization ${cipher.organizationId}`,
      );
    }
    baseKey = orgKey;
  }

  if (typeof cipher.key === "string" && cipher.key.length > 0) {
    const parsed = parseEncString(cipher.key);
    const rawCipherKey = await decryptBytes(parsed, baseKey);
    try {
      return { key: symmetricKeyFromBytes(rawCipherKey), owned: true };
    } finally {
      zeroBytes(rawCipherKey);
    }
  }

  return { key: baseKey, owned: false };
}

async function transformCipher(
  cipher: CipherRecord,
  transform: StringTransform,
): Promise<CipherRecord> {
  const out: CipherRecord = { ...cipher };

  if (typeof cipher.name === "string") {
    out.name = await transform(cipher.name);
  }
  if (typeof cipher.notes === "string") {
    out.notes = await transform(cipher.notes);
  }

  if (cipher.login && typeof cipher.login === "object") {
    const loginOut = await transformObjectFields(cipher.login, LOGIN_ENCRYPTED_FIELDS, transform);
    if (Array.isArray(cipher.login.uris)) {
      loginOut.uris = await Promise.all(
        cipher.login.uris.map((entry) => transformObjectFields(entry, ["uri"], transform)),
      );
    }
    if (Array.isArray(cipher.login.fido2Credentials)) {
      loginOut.fido2Credentials = await Promise.all(
        cipher.login.fido2Credentials.map((entry) =>
          transformObjectFields(entry, FIDO2_ENCRYPTED_FIELDS, transform),
        ),
      );
    }
    out.login = loginOut;
  }

  if (cipher.card && typeof cipher.card === "object") {
    out.card = await transformObjectFields(cipher.card, CARD_ENCRYPTED_FIELDS, transform);
  }

  if (cipher.identity && typeof cipher.identity === "object") {
    out.identity = await transformObjectFields(
      cipher.identity,
      IDENTITY_ENCRYPTED_FIELDS,
      transform,
    );
  }

  if (cipher.sshKey && typeof cipher.sshKey === "object") {
    out.sshKey = await transformObjectFields(cipher.sshKey, SSH_KEY_ENCRYPTED_FIELDS, transform);
  }

  if (Array.isArray(cipher.fields)) {
    out.fields = await Promise.all(
      cipher.fields.map((field) => transformObjectFields(field, FIELD_ENCRYPTED_FIELDS, transform)),
    );
  }

  if (Array.isArray(cipher.passwordHistory)) {
    out.passwordHistory = await Promise.all(
      cipher.passwordHistory.map((entry) => transformObjectFields(entry, ["password"], transform)),
    );
  }

  return out;
}

export async function decryptCipher(
  cipher: CipherRecord,
  userKey: SymmetricKey,
  orgKeys?: ReadonlyMap<string, SymmetricKey>,
): Promise<CipherRecord> {
  if (isUnsupportedV2Cipher(cipher)) {
    throw new CryptoError(
      "UNSUPPORTED_V2_CIPHER",
      `Cipher ${cipher.id} uses an unsupported v2 sealed data blob`,
    );
  }

  const resolved = await resolveCipherKey(cipher, userKey, orgKeys);
  try {
    return await transformCipher(cipher, (value) =>
      value.length === 0 ? Promise.resolve("") : decryptString(value, resolved.key),
    );
  } finally {
    if (resolved.owned) {
      zeroSymmetricKey(resolved.key);
    }
  }
}

export async function decryptCiphers(
  ciphers: ReadonlyArray<CipherRecord>,
  userKey: SymmetricKey,
  orgKeys?: ReadonlyMap<string, SymmetricKey>,
): Promise<DecryptCiphersResult> {
  const decrypted: CipherRecord[] = [];
  const skipped: SkippedCipher[] = [];

  for (const cipher of ciphers) {
    if (isUnsupportedV2Cipher(cipher)) {
      skipped.push({ id: cipher.id, reason: "unsupported_v2_blob" });
      continue;
    }

    try {
      decrypted.push(await decryptCipher(cipher, userKey, orgKeys));
    } catch (error) {
      if (error instanceof CryptoError && error.code === "MISSING_ORG_KEY") {
        skipped.push({ id: cipher.id, reason: "missing_org_key" });
        continue;
      }
      throw error;
    }
  }

  return { ciphers: decrypted, skipped };
}

export async function encryptCipher(
  cipher: CipherRecord,
  userKey: SymmetricKey,
  orgKeys?: ReadonlyMap<string, SymmetricKey>,
): Promise<CipherRecord> {
  if (isUnsupportedV2Cipher(cipher)) {
    throw new CryptoError(
      "UNSUPPORTED_V2_CIPHER",
      `Cipher ${cipher.id} uses an unsupported v2 sealed data blob`,
    );
  }

  const resolved = await resolveCipherKey(cipher, userKey, orgKeys);
  try {
    return await transformCipher(cipher, (value) => encryptString(value, resolved.key));
  } finally {
    if (resolved.owned) {
      zeroSymmetricKey(resolved.key);
    }
  }
}

export async function decryptFolder(
  folder: FolderRecord,
  userKey: SymmetricKey,
): Promise<FolderRecord> {
  const out: FolderRecord = { ...folder };
  if (typeof folder.name === "string" && folder.name.length > 0) {
    out.name = await decryptString(folder.name, userKey);
  }
  return out;
}

export async function encryptFolder(
  folder: FolderRecord,
  userKey: SymmetricKey,
): Promise<FolderRecord> {
  const out: FolderRecord = { ...folder };
  if (typeof folder.name === "string") {
    out.name = await encryptString(folder.name, userKey);
  }
  return out;
}
