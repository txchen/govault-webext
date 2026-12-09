import { describe, expect, it } from "vitest";
import { base64Encode, utf8Encode } from "../src/core/crypto/bytes";
import {
  CipherType,
  CryptoError,
  EncType,
  KdfType,
  decryptCipher,
  decryptCiphers,
  decryptFolder,
  decryptString,
  decryptUserKey,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptBytes,
  encryptBytesWithIv,
  encryptCipher,
  encryptFolder,
  encryptString,
  formatEncString,
  generateSymmetricKey,
  isUnsupportedV2Cipher,
  parseEncString,
  stretchMasterKey,
  symmetricKeyFromBytes,
  symmetricKeyToBytes,
  unwrapOrganizationKey,
  unwrapOrganizationKeys,
  validateKdf,
  type CipherRecord,
  type FolderRecord,
} from "../src/core/crypto";

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe("crypto KDF and symmetric vectors (vaultcore-spec Vectors 1-8)", () => {
  it("Vector 1: rejects KDF parameters below minimums", () => {
    expect(() => validateKdf({ type: KdfType.PBKDF2, iterations: 4999 })).toThrow();
    expect(() =>
      validateKdf({ type: KdfType.Argon2id, iterations: 1, memory: 16, parallelism: 1 }),
    ).toThrow();
    expect(() =>
      validateKdf({ type: KdfType.Argon2id, iterations: 2, memory: 15, parallelism: 1 }),
    ).toThrow();
    expect(() =>
      validateKdf({ type: KdfType.Argon2id, iterations: 1, memory: 15, parallelism: 1 }),
    ).toThrow();
    expect(() =>
      validateKdf({ type: KdfType.Argon2id, iterations: 2, memory: 16, parallelism: 0 }),
    ).toThrow();

    expect(() => validateKdf({ type: KdfType.PBKDF2, iterations: 5000 })).not.toThrow();
    expect(() =>
      validateKdf({ type: KdfType.Argon2id, iterations: 2, memory: 16, parallelism: 1 }),
    ).not.toThrow();
  });

  it("Vector 2: derives PBKDF2-SHA256 master key", async () => {
    const masterKey = await deriveMasterKey("67t9b5g67$%Dh89n", "test_key", {
      type: KdfType.PBKDF2,
      iterations: 10000,
    });
    expect(toHex(masterKey)).toBe(
      "1f4f68e29647b15ac250acd1118184518aa745a7fe95021b27c5402a16c3564b",
    );
  });

  it("Vector 3: derives Argon2id master key via bundled WASM", async () => {
    const masterKey = await deriveMasterKey("67t9b5g67$%Dh89n", "test_key", {
      type: KdfType.Argon2id,
      iterations: 4,
      memory: 32,
      parallelism: 2,
    });
    expect(toHex(masterKey)).toBe(
      "cff0e1b1a213a34c626ab3afe00911f01493ed2ff6968db83ee183f23335e1f2",
    );
  });

  it("Vector 4: stretches master key with HKDF-Expand only (no Extract)", async () => {
    const masterKey = fromHex("1f4f68e29647b15ac250acd1118184518aa745a7fe95021b27c5402a16c3564b");
    const stretched = await stretchMasterKey(masterKey);
    expect(toHex(stretched.enc)).toBe(
      "6f1fb22dee9825728fd77c5387adc3178e8678f93d84a3b671c5bdccbc15ed60",
    );
    expect(toHex(stretched.mac)).toBe(
      "dd7fceea651bca265634221c4e1cb910303d7fa6d1f7c257e81a3055c1f9b39b",
    );
  });

  it("Vector 5: derives PBKDF2 master password hash with email normalization", async () => {
    const emails = ["test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com"];
    for (const email of emails) {
      const masterKey = await deriveMasterKey("asdfasdf", email, {
        type: KdfType.PBKDF2,
        iterations: 100000,
      });
      const authHash = await deriveMasterPasswordHash(masterKey, "asdfasdf");
      expect(authHash).toBe("wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=");
    }
  });

  it("Vector 6: derives Argon2id master password hash", async () => {
    const masterKey = await deriveMasterKey("asdfasdf", "test_salt", {
      type: KdfType.Argon2id,
      iterations: 4,
      memory: 32,
      parallelism: 2,
    });
    const authHash = await deriveMasterPasswordHash(masterKey, "asdfasdf");
    expect(authHash).toBe("PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=");
  });

  it("Vector 7: encrypts, decrypts, and rejects tampered Type 2 EncStrings and Type 0 strings", async () => {
    const rawKey = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      rawKey[i] = i;
    }
    const key = symmetricKeyFromBytes(rawKey);
    const iv = fromHex("d8da2400c4ba965531936ea8b9e32aac");
    const expectedEncStr =
      "2.2NokAMS6llUxk26oueMqrA==|6k0QD71SJLy2WEBDkV4esiTrgkP/z7eoSedSesGLGYE=|PE4sb0jpAwZW+tnyPuW43eeWvSxjvdw3xMJlPGbDlYI=";

    const encrypted = await encryptBytesWithIv(utf8Encode("Bitwarden SDK test vector"), iv, key);
    expect(formatEncString(encrypted)).toBe(expectedEncStr);
    expect(await decryptString(expectedEncStr, key)).toBe("Bitwarden SDK test vector");

    const parsed = parseEncString(expectedEncStr);

    const badIv = { ...parsed, iv: new Uint8Array(parsed.iv!) };
    badIv.iv[0]! ^= 0x01;
    await expect(decryptString(formatEncString(badIv), key)).rejects.toMatchObject({
      code: "INVALID_MAC",
    });

    const badCt = { ...parsed, ct: new Uint8Array(parsed.ct) };
    badCt.ct[0]! ^= 0x01;
    await expect(decryptString(formatEncString(badCt), key)).rejects.toMatchObject({
      code: "INVALID_MAC",
    });

    const badMac = { ...parsed, mac: new Uint8Array(parsed.mac!) };
    badMac.mac[0]! ^= 0x01;
    await expect(decryptString(formatEncString(badMac), key)).rejects.toMatchObject({
      code: "INVALID_MAC",
    });

    const legacyType0 =
      "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQWmS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI=";
    await expect(decryptString(legacyType0, key)).rejects.toMatchObject({
      code: "UNSUPPORTED_ENC_TYPE",
    });
  });

  it("Vector 8: unwraps legacy Type 0 user key and modern Type 2 user key", async () => {
    const legacyMasterKey = await deriveMasterKey("asdfasdfasdf", "legacy@bitwarden.com", {
      type: KdfType.PBKDF2,
      iterations: 600000,
    });
    const protectedLegacyKey =
      "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQWmS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI=";
    const userKey = await decryptUserKey(protectedLegacyKey, legacyMasterKey);
    expect(toHex(userKey.enc)).toBe(
      "0c5f97cb2504ec4389615a3a067ff21cd1a87d1d7618d52c75ca027384a57d94",
    );
    expect(toHex(userKey.mac)).toBe(
      "bad7ea8918a9e31dda39b4ed495bbd33fd1a1134e204864bc2d0b28580e08ca7",
    );

    const stretched = await stretchMasterKey(legacyMasterKey);
    const protectedModernKey = formatEncString(
      await encryptBytes(symmetricKeyToBytes(userKey), stretched),
    );
    const unwrappedModern = await decryptUserKey(protectedModernKey, legacyMasterKey);
    expect(toHex(unwrappedModern.enc)).toBe(toHex(userKey.enc));
    expect(toHex(unwrappedModern.mac)).toBe(toHex(userKey.mac));
  });
});

describe("RSA-OAEP organization key unwrap", () => {
  it("unwraps Type 3 (SHA-256) and Type 4 (SHA-1) organization keys", async () => {
    const userKey = generateSymmetricKey();
    const orgKeySha256 = generateSymmetricKey();
    const orgKeySha1 = generateSymmetricKey();

    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"],
    );

    const pkcs8Der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
    const spkiDer = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));
    const protectedPrivateKey = formatEncString(await encryptBytes(pkcs8Der, userKey));

    const pubSha256 = await crypto.subtle.importKey(
      "spki",
      spkiDer,
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["encrypt"],
    );
    const pubSha1 = await crypto.subtle.importKey(
      "spki",
      spkiDer,
      { name: "RSA-OAEP", hash: "SHA-1" },
      false,
      ["encrypt"],
    );

    const ctSha256 = new Uint8Array(
      await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pubSha256, symmetricKeyToBytes(orgKeySha256)),
    );
    const ctSha1 = new Uint8Array(
      await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pubSha1, symmetricKeyToBytes(orgKeySha1)),
    );

    const encOrgSha256 = `${EncType.Rsa2048_OaepSha256_B64}.${base64Encode(ctSha256)}`;
    const encOrgSha1 = `${EncType.Rsa2048_OaepSha1_B64}.${base64Encode(ctSha1)}`;

    const single = await unwrapOrganizationKey(encOrgSha256, pkcs8Der);
    expect(toHex(single.enc)).toBe(toHex(orgKeySha256.enc));
    expect(toHex(single.mac)).toBe(toHex(orgKeySha256.mac));

    const map = await unwrapOrganizationKeys(
      protectedPrivateKey,
      [
        { id: "org-sha256", key: encOrgSha256 },
        { id: "org-sha1", key: encOrgSha1 },
        { id: "org-empty", key: null },
      ],
      userKey,
    );

    expect(map.size).toBe(2);
    expect(toHex(map.get("org-sha256")!.enc)).toBe(toHex(orgKeySha256.enc));
    expect(toHex(map.get("org-sha256")!.mac)).toBe(toHex(orgKeySha256.mac));
    expect(toHex(map.get("org-sha1")!.enc)).toBe(toHex(orgKeySha1.enc));
    expect(toHex(map.get("org-sha1")!.mac)).toBe(toHex(orgKeySha1.mac));
  });
});

describe("cipher and folder encryption/decryption", () => {
  it("decrypts and re-encrypts per-cipher key items while preserving cipher.key and unknown fields", async () => {
    const userKey = generateSymmetricKey();
    const cipherKey = generateSymmetricKey();
    const wrappedCipherKey = formatEncString(
      await encryptBytes(symmetricKeyToBytes(cipherKey), userKey),
    );

    const plainCipher: CipherRecord = {
      id: "cipher-1",
      type: CipherType.Login,
      folderId: "folder-1",
      organizationId: null,
      favorite: true,
      reprompt: 1,
      key: wrappedCipherKey,
      name: "Example Login",
      notes: "Some notes",
      archivedDate: null,
      unknownTopLevel: { nested: [1, 2, 3] },
      login: {
        username: "alice@example.com",
        password: "secret-password",
        totp: "JBSWY3DPEHPK3PXP",
        uris: [
          {
            uri: "https://example.com/login",
            match: 0,
            uriChecksum: "preserved-unknown-uri-field",
          },
        ],
        fido2Credentials: [{ credentialId: "cred-1" }],
      },
      fields: [{ name: "PIN", value: "1234", type: 1, linkedId: null, extraField: "keep" }],
      passwordHistory: [{ password: "old-password", lastUsedDate: "2026-01-01T00:00:00Z" }],
    };

    const encrypted = await encryptCipher(plainCipher, userKey);

    expect(encrypted.key).toBe(wrappedCipherKey);
    expect(encrypted.name).not.toBe("Example Login");
    // Verify field was encrypted with per-cipher key, not userKey
    await expect(decryptString(encrypted.name!, userKey)).rejects.toBeInstanceOf(CryptoError);
    expect(await decryptString(encrypted.name!, cipherKey)).toBe("Example Login");

    const decrypted = await decryptCipher(encrypted, userKey);
    expect(decrypted).toEqual(plainCipher);
  });

  it("decrypts organization ciphers and preserves unknown cipher types losslessly", async () => {
    const userKey = generateSymmetricKey();
    const orgKey = generateSymmetricKey();
    const orgKeys = new Map([["org-1", orgKey]]);

    const bankCipher: CipherRecord = {
      id: "cipher-bank",
      type: CipherType.BankAccount,
      organizationId: "org-1",
      name: "Shared Checking",
      notes: null,
      bankAccount: { routingNumber: "2.opaque-unknown-type-payload" },
    };

    const encrypted = await encryptCipher(bankCipher, userKey, orgKeys);
    expect(await decryptString(encrypted.name!, orgKey)).toBe("Shared Checking");

    const decrypted = await decryptCipher(encrypted, userKey, orgKeys);
    expect(decrypted).toEqual(bankCipher);
  });

  it("detects and cleanly skips unsupported v2 sealed cipher.data blobs", async () => {
    const userKey = generateSymmetricKey();
    const v1Cipher = await encryptCipher(
      {
        id: "cipher-v1",
        type: CipherType.SecureNote,
        name: "Regular Note",
        secureNote: { type: 0 },
      },
      userKey,
    );
    const v2Cipher: CipherRecord = {
      id: "cipher-v2",
      type: CipherType.Login,
      data: "2.sealedV2Payload==|ciphertext==|mac==",
    };

    const legacyJsonDataCipher: CipherRecord = {
      ...v1Cipher,
      id: "cipher-legacy-json-data",
      data: '{"Name":"2.iv==|ct==|mac==","Notes":null}',
    };

    expect(isUnsupportedV2Cipher(v1Cipher)).toBe(false);
    expect(isUnsupportedV2Cipher(legacyJsonDataCipher)).toBe(false);
    expect(isUnsupportedV2Cipher(v2Cipher)).toBe(true);

    await expect(decryptCipher(v2Cipher, userKey)).rejects.toMatchObject({
      code: "UNSUPPORTED_V2_CIPHER",
    });

    const result = await decryptCiphers([v1Cipher, v2Cipher], userKey);
    expect(result.ciphers).toHaveLength(1);
    expect(result.ciphers[0]!.name).toBe("Regular Note");
    expect(result.skipped).toEqual([{ id: "cipher-v2", reason: "unsupported_v2_blob" }]);
  });

  it("encrypts and decrypts folders while preserving unknown fields", async () => {
    const userKey = generateSymmetricKey();
    const folder: FolderRecord = {
      id: "folder-1",
      name: "Work",
      revisionDate: "2026-01-01T00:00:00Z",
    };

    const encrypted = await encryptFolder(folder, userKey);
    expect(encrypted.name).not.toBe("Work");
    expect(await decryptFolder(encrypted, userKey)).toEqual(folder);
  });
});
