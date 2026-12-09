import { describe, expect, it, vi } from "vitest";
import { installPasskeyMainHook } from "../src/autofill/passkey-main-hook";
import { createPasskeyModalView } from "../src/autofill/passkey-modal";
import type { FetchLike } from "../src/core/api/client";
import { resolveEndpoints } from "../src/core/api/endpoints";
import { StandaloneBackend } from "../src/core/backend/standalone";
import { concatBytes, toBufferSource, utf8Decode, utf8Encode } from "../src/core/crypto/bytes";
import {
  CipherType,
  decryptCipher,
  encryptCipher,
  type CipherFido2CredentialWire,
  type CipherRecord,
} from "../src/core/crypto/cipher";
import { createMessageRouter } from "../src/core/messaging/protocol";
import {
  generateSymmetricKey,
  symmetricKeyToBytes,
  type SymmetricKey,
} from "../src/core/crypto/symmetric";
import { encodeCbor, type CborKey, type CborValue } from "../src/core/passkey/cbor";
import {
  AUTH_DATA_FLAGS_CREATE,
  AUTH_DATA_FLAGS_GET,
  base64UrlDecode,
  base64UrlEncode,
  buildAttestationObject,
  buildAuthenticatorData,
  buildClientDataJson,
  COSE_ALG_ES256,
  credentialIdToRawBytes,
  encodeCoseP256PublicKey,
  generatePasskeyCredential,
  p1363ToDer,
  sha256,
  signPasskeyAssertion,
} from "../src/core/passkey/crypto";
import { validatePasskeyOriginAndRpId } from "../src/core/passkey/rp-id";
import {
  SessionStore,
  SettingsStore,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { makeAccountKey, SnapshotStore, type KeyValueStorage } from "../src/core/storage/snapshot";

function createMemoryStorage(): KeyValueStorage & SessionStorageAdapter {
  const map = new Map<string, unknown>();
  return {
    async get(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      const out: Record<string, unknown> = {};
      for (const k of list) {
        if (map.has(k)) {
          out[k] = map.get(k);
        }
      }
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) {
        map.set(k, v);
      }
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) {
        map.delete(k);
      }
    },
    async setAccessLevel() {},
  };
}

function derToP1363(der: Uint8Array): Uint8Array<ArrayBuffer> {
  expect(der[0]).toBe(0x30);
  let pos = 2;
  expect(der[pos]).toBe(0x02);
  const rLen = der[pos + 1]!;
  const rBytes = der.subarray(pos + 2, pos + 2 + rLen);
  pos += 2 + rLen;
  expect(der[pos]).toBe(0x02);
  const sLen = der[pos + 1]!;
  const sBytes = der.subarray(pos + 2, pos + 2 + sLen);

  const out = new Uint8Array(new ArrayBuffer(64));
  const copyPad32 = (src: Uint8Array, offset: number) => {
    const trimmed = src[0] === 0 && src.byteLength > 32 ? src.subarray(src.byteLength - 32) : src;
    out.set(trimmed, offset + (32 - trimmed.byteLength));
  };
  copyPad32(rBytes, 0);
  copyPad32(sBytes, 32);
  return out;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function setupUnlockedRouter(options?: {
  ciphers?: CipherRecord[];
  fetch?: FetchLike;
}) {
  const local = createMemoryStorage();
  const sessionMem = createMemoryStorage();
  const snapshotStore = new SnapshotStore(local);
  const sessionStore = new SessionStore(sessionMem);
  const settingsStore = new SettingsStore(local);
  const userKey = generateSymmetricKey();
  const endpoints = resolveEndpoints("https://vault.example.com");
  const accountId = "acct-1";

  await snapshotStore.save({
    accountId,
    email: "alice@example.com",
    endpoints,
    deviceIdentifier: "dev-1",
    kdf: { type: 0, iterations: 600000 },
    protectedKey: "2.dummy|key|mac",
    refreshToken: "refresh-1",
    lastSyncAt: "2026-04-01T00:00:00.000Z",
    syncPayload: {
      profile: {
        id: accountId,
        email: "alice@example.com",
        key: "2.dummy|key|mac",
        organizations: [],
      },
      folders: [],
      collections: [],
      policies: [],
      ciphers: options?.ciphers ?? [],
    },
  });

  await sessionStore.save({
    accountKey: makeAccountKey(endpoints.baseUrl, accountId),
    accountId,
    userKey,
    orgKeys: new Map<string, SymmetricKey>(),
    accessToken: "access-1",
  });

  const backend = new StandaloneBackend({
    snapshotStore,
    sessionStore,
    settingsStore,
    deviceType: 2,
    fetch: options?.fetch,
  });

  const router = createMessageRouter({
    runtimeId: "ext-id",
    backend,
  });

  return { backend, router, userKey, settingsStore };
}

describe("CBOR and WebAuthn crypto", () => {
  it("encodes deterministic CBOR integers, bytes, strings, and canonical maps", () => {
    expect(Array.from(encodeCbor(0))).toEqual([0x00]);
    expect(Array.from(encodeCbor(23))).toEqual([0x17]);
    expect(Array.from(encodeCbor(24))).toEqual([0x18, 24]);
    expect(Array.from(encodeCbor(-1))).toEqual([0x20]);
    expect(Array.from(encodeCbor(-7))).toEqual([0x26]);
    expect(Array.from(encodeCbor(new Uint8Array([1, 2])))).toEqual([0x42, 1, 2]);
    expect(Array.from(encodeCbor("fmt"))).toEqual([0x63, 0x66, 0x6d, 0x74]);
    expect(Array.from(encodeCbor({}))).toEqual([0xa0]);

    const cose = encodeCoseP256PublicKey(new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22));
    expect(cose.byteLength).toBe(77);
    expect(cose[0]).toBe(0xa5);
    expect(cose[1]).toBe(0x01);
    expect(cose[2]).toBe(0x02);
    expect(cose[3]).toBe(0x03);
    expect(cose[4]).toBe(0x26);
    expect(cose[5]).toBe(0x20);
    expect(cose[6]).toBe(0x01);
    expect(cose[7]).toBe(0x21);
    expect(cose[8]).toBe(0x58);
    expect(cose[9]).toBe(0x20);

    const map = new Map<CborKey, CborValue>([
      ["authData", new Uint8Array([9])],
      ["fmt", "none"],
      ["attStmt", {}],
    ]);
    const encodedMap = encodeCbor(map);
    expect(encodedMap[0]).toBe(0xa3);
    expect(utf8Decode(encodedMap.subarray(2, 5))).toBe("fmt");
  });

  it("converts P1363 to ASN.1 DER handling high-bit padding and leading zeros", () => {
    const raw = new Uint8Array(64);
    raw[0] = 0x80;
    raw[31] = 0x01;
    raw[32] = 0x00;
    raw[33] = 0x00;
    raw[63] = 0x7f;

    const der = p1363ToDer(raw);
    expect(der[0]).toBe(0x30);
    expect(der[2]).toBe(0x02);
    expect(der[3]).toBe(33);
    expect(der[4]).toBe(0x00);
    expect(der[5]).toBe(0x80);

    const sOffset = 2 + 2 + 33;
    expect(der[sOffset]).toBe(0x02);
    expect(der[sOffset + 1]).toBe(1);
    expect(der[sOffset + 2]).toBe(0x7f);

    const roundTrip = derToP1363(der);
    expect(Array.from(roundTrip)).toEqual(Array.from(raw));
  });

  it("generates a P-256 passkey, builds valid attestation/authData, and verifies assertion signature", async () => {
    const challenge = base64UrlEncode(utf8Encode("test-challenge-1234"));
    const userHandle = base64UrlEncode(utf8Encode("user-handle-42"));

    const generated = await generatePasskeyCredential({
      rpId: "example.com",
      rpName: "Example",
      origin: "https://example.com",
      challenge,
      userHandleBase64Url: userHandle,
      userName: "alice@example.com",
      userDisplayName: "Alice",
      discoverable: true,
      credProps: true,
      now: Date.UTC(2026, 3, 1, 12, 0, 0),
    });

    expect(generated.credential.keyType).toBe("public-key");
    expect(generated.credential.keyAlgorithm).toBe("ECDSA");
    expect(generated.credential.keyCurve).toBe("P-256");
    expect(generated.credential.counter).toBe("0");
    expect(generated.credential.discoverable).toBe("true");
    expect(generated.credential.creationDate).toBe("2026-04-01T12:00:00.000Z");

    const rawIdBytes = credentialIdToRawBytes(generated.credential.credentialId!);
    expect(rawIdBytes.byteLength).toBe(16);
    expect(generated.response.id).toBe(base64UrlEncode(rawIdBytes));
    expect(generated.response.publicKeyAlgorithm).toBe(COSE_ALG_ES256);
    expect(generated.response.credPropsRk).toBe(true);

    const authData = base64UrlDecode(generated.response.authenticatorData);
    const expectedRpHash = await sha256(utf8Encode("example.com"));
    expect(Array.from(authData.subarray(0, 32))).toEqual(Array.from(expectedRpHash));
    expect(authData[32]).toBe(AUTH_DATA_FLAGS_CREATE);
    expect(AUTH_DATA_FLAGS_CREATE).toBe(0x59);
    expect(authData[32]! & 0x04).toBe(0);
    expect(new DataView(authData.buffer).getUint32(33, false)).toBe(0);
    expect(Array.from(authData.subarray(37, 53))).toEqual(new Array(16).fill(0));
    expect(new DataView(authData.buffer).getUint16(53, false)).toBe(16);
    expect(authData.byteLength).toBe(37 + 16 + 2 + 16 + 77);

    const attObj = base64UrlDecode(generated.response.attestationObject);
    expect(Array.from(attObj)).toEqual(Array.from(buildAttestationObject(authData)));

    const createClientData = JSON.parse(
      utf8Decode(base64UrlDecode(generated.response.clientDataJSON)),
    );
    expect(createClientData).toEqual({
      type: "webauthn.create",
      challenge,
      origin: "https://example.com",
      crossOrigin: false,
    });

    const getChallenge = base64UrlEncode(utf8Encode("assertion-challenge-999"));
    const assertion = await signPasskeyAssertion({
      credential: generated.credential,
      rpId: "example.com",
      origin: "https://example.com",
      challenge: getChallenge,
    });

    expect(assertion.id).toBe(generated.response.id);
    expect(assertion.userHandle).toBe(userHandle);

    const getAuthData = base64UrlDecode(assertion.authenticatorData);
    expect(getAuthData.byteLength).toBe(37);
    expect(getAuthData[32]).toBe(AUTH_DATA_FLAGS_GET);
    expect(AUTH_DATA_FLAGS_GET).toBe(0x19);
    expect(getAuthData[32]! & 0x04).toBe(0);

    const getClientDataBytes = base64UrlDecode(assertion.clientDataJSON);
    const signedInput = concatBytes(getAuthData, await sha256(getClientDataBytes));
    const derSig = base64UrlDecode(assertion.signature);
    const p1363Sig = derToP1363(derSig);

    const spkiKey = await crypto.subtle.importKey(
      "spki",
      toBufferSource(base64UrlDecode(generated.response.publicKey)),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );

    const verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      spkiKey,
      toBufferSource(p1363Sig),
      toBufferSource(signedInput),
    );
    expect(verified).toBe(true);
  });
});

describe("RP ID validation", () => {
  it("accepts valid HTTPS origins, registrable parent domains, and localhost", () => {
    expect(validatePasskeyOriginAndRpId("https://github.com/login", 0, "github.com")).toEqual({
      origin: "https://github.com",
      originHostname: "github.com",
      rpId: "github.com",
    });

    expect(
      validatePasskeyOriginAndRpId("https://login.example.co.uk/auth", 0, "example.co.uk"),
    ).toEqual({
      origin: "https://login.example.co.uk",
      originHostname: "login.example.co.uk",
      rpId: "example.co.uk",
    });

    expect(validatePasskeyOriginAndRpId("http://localhost:3000/", 0, "localhost")).toEqual({
      origin: "http://localhost:3000",
      originHostname: "localhost",
      rpId: "localhost",
    });

    expect(validatePasskeyOriginAndRpId("https://foo.github.io/app", 0, undefined)).toEqual({
      origin: "https://foo.github.io",
      originHostname: "foo.github.io",
      rpId: "foo.github.io",
    });
  });

  it("rejects non-HTTPS non-localhost, IPs, cross-site RP IDs, public suffixes, and subframes", () => {
    expect(validatePasskeyOriginAndRpId("http://example.com/", 0, "example.com")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://127.0.0.1/", 0, "127.0.0.1")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://[::1]/", 0, "::1")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://evil.com/", 0, "github.com")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://a.example.com/", 0, "b.example.com")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://example.com/", 0, "com")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://example.co.uk/", 0, "co.uk")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://foo.github.io/", 0, "github.io")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://github.com/", 1, "github.com")).toBeNull();
    expect(validatePasskeyOriginAndRpId("https://github.com/", undefined, "github.com")).toBeNull();
    expect(
      validatePasskeyOriginAndRpId("https://github.com/", 0, 123 as unknown as string),
    ).toBeNull();
  });
});

describe("cipher.ts fido2Credentials wire encryption", () => {
  it("encrypts all 12 fields as Type 2 EncString while preserving plaintext creationDate and unknown fields", async () => {
    const userKey = generateSymmetricKey();
    const cred: CipherFido2CredentialWire = {
      credentialId: "550e8400-e29b-41d4-a716-446655440000",
      keyType: "public-key",
      keyAlgorithm: "ECDSA",
      keyCurve: "P-256",
      keyValue: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg_test",
      rpId: "example.com",
      rpName: "Example",
      userHandle: "dXNlci0x",
      userName: "alice@example.com",
      userDisplayName: "Alice",
      counter: "0",
      discoverable: "true",
      creationDate: "2026-04-01T12:34:56.789Z",
      unknownExtra: { keep: 123 },
    };

    const plain: CipherRecord = {
      id: "cipher-1",
      type: CipherType.Login,
      name: "Example",
      login: {
        username: "alice@example.com",
        password: null,
        fido2Credentials: [cred],
      },
    };

    const encrypted = await encryptCipher(plain, userKey);
    const encCred = encrypted.login!.fido2Credentials![0]!;

    const encryptedFields = [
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

    for (const field of encryptedFields) {
      expect(typeof encCred[field]).toBe("string");
      expect(String(encCred[field])).toMatch(/^2\./);
    }
    expect(encCred.creationDate).toBe("2026-04-01T12:34:56.789Z");
    expect(encCred.unknownExtra).toEqual({ keep: 123 });

    const decrypted = await decryptCipher(encrypted, userKey);
    expect(decrypted.login!.fido2Credentials![0]).toEqual(cred);
  });
});

describe("End-to-end Standalone passkey protocol", () => {
  it("creates, persists before return, asserts, and enforces exclude/allow/reprompt/blocked/settings/frameId", async () => {
    let createdCount = 0;
    let failServer = false;
    const fetchFn: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/ciphers") && init?.method === "POST") {
        if (failServer) {
          return jsonResponse({ message: "Server down" }, 500);
        }
        createdCount++;
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse({
          id: `cipher-new-${createdCount}`,
          revisionDate: "2026-04-01T12:00:00.000Z",
          ...body,
        });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const { router, backend, settingsStore, userKey } = await setupUnlockedRouter({
      fetch: fetchFn,
    });

    const sender = { id: "ext-id", frameId: 0, url: "https://example.com/register" };
    const challenge = base64UrlEncode(utf8Encode("chal-1"));
    const userHandle = base64UrlEncode(utf8Encode("uh-1"));

    // frameId !== 0 rejected
    const subframeRes = await router(
      {
        type: "content/passkey-prepare-create",
        payload: {
          rpId: "example.com",
          userName: "alice@example.com",
          userHandle,
          excludeCredentialIds: [],
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        },
      },
      { id: "ext-id", frameId: 2, url: "https://example.com/register" },
    );
    expect(subframeRes.ok).toBe(false);
    if (!subframeRes.ok) {
      expect(subframeRes.error.code).toBe("FORBIDDEN");
    }

    // prepare-create succeeds
    const prepCreate = await router(
      {
        type: "content/passkey-prepare-create",
        payload: {
          rpId: "example.com",
          rpName: "Example",
          userName: "alice@example.com",
          userHandle,
          excludeCredentialIds: [],
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        },
      },
      sender,
    );
    expect(prepCreate).toEqual({
      ok: true,
      data: { action: "prompt", rpId: "example.com", rpName: "Example", targets: [] },
    });

    // Server failure prevents returning an unsaved passkey
    failServer = true;
    const failedCreate = await router(
      {
        type: "content/passkey-create",
        payload: {
          rpId: "example.com",
          rpName: "Example",
          userName: "alice@example.com",
          userHandle,
          challenge,
          excludeCredentialIds: [],
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          discoverable: true,
        },
      },
      sender,
    );
    expect(failedCreate.ok).toBe(false);
    expect(createdCount).toBe(0);
    failServer = false;

    // Successful create persists to server before returning
    const createdRes = await router(
      {
        type: "content/passkey-create",
        payload: {
          rpId: "example.com",
          rpName: "Example",
          userName: "alice@example.com",
          userHandle,
          challenge,
          excludeCredentialIds: [],
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          discoverable: true,
        },
      },
      sender,
    );
    expect(createdRes.ok).toBe(true);
    expect(createdCount).toBe(1);
    const createdPayload = createdRes.ok
      ? (createdRes.data as { id: string; publicKey: string })
      : null;
    expect(createdPayload).not.toBeNull();
    expect("keyValue" in (createdPayload as Record<string, unknown>)).toBe(false);

    // Detail exposes safe passkey metadata without keyValue
    const detail = await backend.getCipher("cipher-new-1");
    expect(detail.hasPasskey).toBe(true);
    expect(detail.passkeys).toHaveLength(1);
    expect(detail.passkeys![0]!.rpId).toBe("example.com");
    expect("keyValue" in (detail.passkeys![0] as unknown as Record<string, unknown>)).toBe(false);

    // excludeCredentials hit -> fallback
    const exclRes = await router(
      {
        type: "content/passkey-prepare-create",
        payload: {
          rpId: "example.com",
          userName: "alice@example.com",
          userHandle,
          excludeCredentialIds: [createdPayload!.id],
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        },
      },
      sender,
    );
    expect(exclRes).toEqual({ ok: true, data: { action: "fallback" } });

    // allowCredentials miss -> fallback
    const allowMiss = await router(
      {
        type: "content/passkey-prepare-get",
        payload: { rpId: "example.com", allowCredentialIds: ["non-existent-id"] },
      },
      sender,
    );
    expect(allowMiss).toEqual({ ok: true, data: { action: "fallback" } });

    // allowCredentials hit -> prompt & assert
    const prepGet = await router(
      {
        type: "content/passkey-prepare-get",
        payload: { rpId: "example.com", allowCredentialIds: [createdPayload!.id] },
      },
      sender,
    );
    expect(prepGet.ok).toBe(true);
    const candidate =
      prepGet.ok && (prepGet.data as { action: string }).action === "prompt"
        ? (prepGet.data as { credentials: Array<{ cipherId: string; credentialId: string }> })
            .credentials[0]!
        : null;
    expect(candidate).not.toBeNull();

    const assertRes = await router(
      {
        type: "content/passkey-assert",
        payload: {
          rpId: "example.com",
          challenge: base64UrlEncode(utf8Encode("chal-get")),
          cipherId: candidate!.cipherId,
          credentialId: candidate!.credentialId,
          allowCredentialIds: [createdPayload!.id],
        },
      },
      sender,
    );
    expect(assertRes.ok).toBe(true);

    // blockedDomains -> fallback
    await settingsStore.update({ blockedDomains: ["example.com"] });
    const blockedRes = await router(
      {
        type: "content/passkey-prepare-get",
        payload: { rpId: "example.com", allowCredentialIds: [] },
      },
      sender,
    );
    expect(blockedRes).toEqual({ ok: true, data: { action: "fallback" } });

    // passkeysEnabled === false -> fallback
    await settingsStore.update({ blockedDomains: [], passkeysEnabled: false });
    const disabledRes = await router(
      {
        type: "content/passkey-prepare-get",
        payload: { rpId: "example.com", allowCredentialIds: [] },
      },
      sender,
    );
    expect(disabledRes).toEqual({ ok: true, data: { action: "fallback" } });

    // reprompt: true -> REPROMPT_REQUIRED on assert
    const repromptCred = await generatePasskeyCredential({
      rpId: "reprompt.example.com",
      rpName: "Reprompt",
      origin: "https://reprompt.example.com",
      challenge,
      userHandleBase64Url: userHandle,
      userName: "bob@example.com",
      userDisplayName: "Bob",
      discoverable: true,
    });
    const repromptKey = generateSymmetricKey();
    expect(symmetricKeyToBytes(repromptKey).byteLength).toBe(64);
    const encForEnv = await encryptCipher(
      {
        id: "cipher-reprompt",
        type: CipherType.Login,
        reprompt: 1,
        name: "Reprompt Item",
        login: {
          username: "bob@example.com",
          fido2Credentials: [repromptCred.credential],
        },
      },
      repromptKey,
    );
    const local2 = createMemoryStorage();
    const session2 = createMemoryStorage();
    const snap2 = new SnapshotStore(local2);
    const sess2 = new SessionStore(session2);
    const set2 = new SettingsStore(local2);
    const endpoints2 = resolveEndpoints("https://vault.example.com");
    await snap2.save({
      accountId: "acct-2",
      email: "bob@example.com",
      endpoints: endpoints2,
      deviceIdentifier: "dev-2",
      kdf: { type: 0, iterations: 600000 },
      protectedKey: "2.dummy|key|mac",
      refreshToken: "r2",
      lastSyncAt: "2026-04-01T00:00:00.000Z",
      syncPayload: {
        profile: { id: "acct-2", email: "bob@example.com", organizations: [] },
        folders: [],
        collections: [],
        policies: [],
        ciphers: [encForEnv],
      },
    });
    await sess2.save({
      accountKey: makeAccountKey(endpoints2.baseUrl, "acct-2"),
      accountId: "acct-2",
      userKey: repromptKey,
      orgKeys: new Map(),
      accessToken: "a2",
    });
    const repromptBackend = new StandaloneBackend({
      snapshotStore: snap2,
      sessionStore: sess2,
      settingsStore: set2,
      deviceType: 2,
    });
    const repromptRouter = createMessageRouter({ runtimeId: "ext-id", backend: repromptBackend });

    const repromptAssert = await repromptRouter(
      {
        type: "content/passkey-assert",
        payload: {
          rpId: "reprompt.example.com",
          challenge,
          cipherId: "cipher-reprompt",
          credentialId: repromptCred.credential.credentialId!,
          allowCredentialIds: [],
        },
      },
      { id: "ext-id", frameId: 0, url: "https://reprompt.example.com/login" },
    );
    expect(repromptAssert.ok).toBe(false);
    if (!repromptAssert.ok) {
      expect(repromptAssert.error.code).toBe("REPROMPT_REQUIRED");
    }
  });

  it("strips legacy JSON data field from PUT /api/ciphers/{id} when saving passkey to an existing login", async () => {
    const userKey = generateSymmetricKey();
    const existingCipher = await encryptCipher(
      {
        id: "cipher-legacy-data",
        type: CipherType.Login,
        name: "Example Login",
        data: '{"Name":"2.stale|data|mac"}',
        revisionDate: "2026-04-01T10:00:00.000Z",
        login: {
          username: "alice@example.com",
          password: "secret",
          uris: [{ uri: "https://example.com/login" }],
        },
      },
      userKey,
    );

    let capturedPut: Record<string, unknown> | null = null;
    const fetchFn: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/ciphers/cipher-legacy-data") && init?.method === "PUT") {
        capturedPut = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse({
          id: "cipher-legacy-data",
          revisionDate: "2026-04-01T12:00:00.000Z",
          ...capturedPut,
        });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const local = createMemoryStorage();
    const sessionMem = createMemoryStorage();
    const snapshotStore = new SnapshotStore(local);
    const sessionStore = new SessionStore(sessionMem);
    const settingsStore = new SettingsStore(local);
    const endpoints = resolveEndpoints("https://vault.example.com");
    const accountId = "acct-1";

    await snapshotStore.save({
      accountId,
      email: "alice@example.com",
      endpoints,
      deviceIdentifier: "dev-1",
      kdf: { type: 0, iterations: 600000 },
      protectedKey: "2.dummy|key|mac",
      refreshToken: "refresh-1",
      lastSyncAt: "2026-04-01T00:00:00.000Z",
      syncPayload: {
        profile: { id: accountId, email: "alice@example.com", key: "2.dummy|key|mac", organizations: [] },
        folders: [],
        collections: [],
        policies: [],
        ciphers: [existingCipher],
      },
    });
    await sessionStore.save({
      accountKey: makeAccountKey(endpoints.baseUrl, accountId),
      accountId,
      userKey,
      orgKeys: new Map<string, SymmetricKey>(),
      accessToken: "access-1",
    });

    const backend = new StandaloneBackend({
      snapshotStore,
      sessionStore,
      settingsStore,
      deviceType: 2,
      fetch: fetchFn,
    });

    const generated = await generatePasskeyCredential({
      rpId: "example.com",
      rpName: "Example",
      origin: "https://example.com",
      challenge: base64UrlEncode(utf8Encode("chal-put")),
      userHandleBase64Url: base64UrlEncode(utf8Encode("uh-put")),
      userName: "alice@example.com",
      userDisplayName: "Alice",
      discoverable: true,
    });

    const saved = await backend.savePasskeyCredential({
      targetCipherId: "cipher-legacy-data",
      name: "Example Login",
      username: "alice@example.com",
      origin: "https://example.com",
      credential: generated.credential,
    });

    expect(capturedPut).not.toBeNull();
    expect("data" in (capturedPut as unknown as Record<string, unknown>)).toBe(false);
    expect(saved.passkeys).toHaveLength(1);
    expect(saved.passkeys?.[0]?.credentialId).toBe(generated.credential.credentialId);
  });
});

describe("Closed Shadow DOM passkey modal and MAIN hook", () => {
  it("enforces isTrusted, uses closed shadow DOM, supports fallback, and renders textContent safely", () => {
    const capturedRoots: ShadowRoot[] = [];
    const origAttach = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init: ShadowRootInit) {
      const root = origAttach.call(this, init);
      capturedRoots.push(root);
      return root;
    };

    try {
      const modal = createPasskeyModalView(document);
      const onSave = vi.fn();
      const onFallback = vi.fn();
      const onCancel = vi.fn();

      const initialBodyHtml = document.body.innerHTML;
      modal.showSave({
        rpId: "example.com",
        rpName: "<img src=x onerror=alert(1)>",
        userName: "alice@example.com",
        targets: [],
        onSave,
        onFallback,
        onCancel,
      });

      expect(modal.isVisible()).toBe(true);
      expect(document.body.innerHTML).toBe(initialBodyHtml);

      const host = document.documentElement.querySelector("govault-passkey-host");
      expect(host).not.toBeNull();
      expect(host?.shadowRoot).toBeNull();
      expect(capturedRoots).toHaveLength(1);

      const root = capturedRoots[0]!;
      expect(root.querySelector("img")).toBeNull();
      expect(root.textContent).toContain("<img src=x onerror=alert(1)>");

      // Synthetic untrusted click on Save must be ignored
      const saveBtn = Array.from(root.querySelectorAll("button")).find(
        (b) => b.textContent === "Save passkey",
      )!;
      saveBtn.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      expect(onSave).not.toHaveBeenCalled();

      // Trusted click on Save invokes onSave
      const trustedEvent = new MouseEvent("click", { bubbles: true });
      Object.defineProperty(trustedEvent, "isTrusted", { value: true });
      saveBtn.dispatchEvent(trustedEvent);
      expect(onSave).toHaveBeenCalledTimes(1);

      // While busy, close button is disabled and Escape is ignored
      modal.setBusy(true, "Saving...");
      const closeBtn = root.querySelector("button.x") as HTMLButtonElement;
      expect(closeBtn.disabled).toBe(true);
      document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
      expect(onCancel).not.toHaveBeenCalled();
      expect(modal.isVisible()).toBe(true);

      // Error re-enables buttons
      modal.showError("Server error");
      expect(closeBtn.disabled).toBe(false);

      // Fallback button closes modal and invokes onFallback
      const fbBtn = Array.from(root.querySelectorAll("button")).find(
        (b) => b.textContent === "Use browser/device passkey",
      )!;
      fbBtn.click();
      expect(onFallback).toHaveBeenCalledTimes(1);
      expect(modal.isVisible()).toBe(false);
      expect(document.documentElement.querySelector("govault-passkey-host")).toBeNull();
    } finally {
      Element.prototype.attachShadow = origAttach;
    }
  });

  it("reconstructs PublicKeyCredential on WebIDL getter-only prototypes and omits null userHandle in toJSON", async () => {
    class MockPublicKeyCredential {
      get id(): string {
        throw new TypeError("Illegal invocation");
      }
      get rawId(): ArrayBuffer {
        throw new TypeError("Illegal invocation");
      }
      get type(): string {
        throw new TypeError("Illegal invocation");
      }
      get authenticatorAttachment(): string | null {
        throw new TypeError("Illegal invocation");
      }
      get response(): AuthenticatorResponse {
        throw new TypeError("Illegal invocation");
      }
    }
    class MockAttestationResponse {
      get clientDataJSON(): ArrayBuffer {
        throw new TypeError("Illegal invocation");
      }
      get attestationObject(): ArrayBuffer {
        throw new TypeError("Illegal invocation");
      }
    }
    class MockAssertionResponse {
      get clientDataJSON(): ArrayBuffer {
        throw new TypeError("Illegal invocation");
      }
      get authenticatorData(): ArrayBuffer {
        throw new TypeError("Illegal invocation");
      }
      get signature(): ArrayBuffer {
        throw new TypeError("Illegal invocation");
      }
      get userHandle(): ArrayBuffer | null {
        throw new TypeError("Illegal invocation");
      }
    }

    const prevPKC = globalThis.PublicKeyCredential;
    const prevAtt = globalThis.AuthenticatorAttestationResponse;
    const prevAss = globalThis.AuthenticatorAssertionResponse;
    const prevCreds = Object.getOwnPropertyDescriptor(navigator, "credentials");

    Object.defineProperty(globalThis, "PublicKeyCredential", {
      value: MockPublicKeyCredential,
      configurable: true,
    });
    Object.defineProperty(globalThis, "AuthenticatorAttestationResponse", {
      value: MockAttestationResponse,
      configurable: true,
    });
    Object.defineProperty(globalThis, "AuthenticatorAssertionResponse", {
      value: MockAssertionResponse,
      configurable: true,
    });
    Object.defineProperty(navigator, "credentials", {
      value: {
        create: vi.fn(async () => null),
        get: vi.fn(async () => null),
      },
      configurable: true,
    });

    const uninstall = installPasskeyMainHook(window);
    const replyMsg = (data: unknown) => {
      window.dispatchEvent(
        new MessageEvent("message", {
          data,
          origin: window.location.origin,
          source: window,
        }),
      );
    };
    const bridgeReply = (e: MessageEvent) => {
      const m = e.data as { __gvPasskey?: number; dir?: string; kind?: string; nonce?: string; payload?: { op?: string } } | null;
      if (m?.__gvPasskey !== 1 || m.dir !== "main->isolated" || m.kind !== "request") {
        return;
      }
      replyMsg({ __gvPasskey: 1, dir: "isolated->main", kind: "ack", nonce: m.nonce });
      if (m.payload?.op === "create") {
        replyMsg({
          __gvPasskey: 1,
          dir: "isolated->main",
          kind: "result",
          nonce: m.nonce,
          payload: {
            id: "AQID",
            rawId: "AQID",
            clientDataJSON: "e30",
            attestationObject: "oA",
            authenticatorData: "AAAA",
            publicKey: "BBBB",
            publicKeyAlgorithm: -7,
            transports: ["internal", "hybrid"],
            credPropsRk: true,
          },
        });
      } else {
        replyMsg({
          __gvPasskey: 1,
          dir: "isolated->main",
          kind: "result",
          nonce: m.nonce,
          payload: {
            id: "AQID",
            rawId: "AQID",
            clientDataJSON: "e30",
            authenticatorData: "AAAA",
            signature: "CCCC",
            userHandle: null,
          },
        });
      }
    };
    window.addEventListener("message", bridgeReply);

    try {
      const created = (await navigator.credentials.create({
        publicKey: {
          rp: { name: "Test" },
          user: { id: new Uint8Array([1, 2]), name: "u", displayName: "U" },
          challenge: new Uint8Array([3, 4]),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          extensions: { credProps: true } as AuthenticationExtensionsClientInputs,
        },
      })) as unknown as PublicKeyCredential & { toJSON(): Record<string, any> };

      expect(created).toBeInstanceOf(MockPublicKeyCredential);
      expect(created.response).toBeInstanceOf(MockAttestationResponse);
      expect(created.id).toBe("AQID");
      expect(new Uint8Array(created.rawId)).toEqual(new Uint8Array([1, 2, 3]));
      const att = created.response as AuthenticatorAttestationResponse;
      expect(att.getTransports()).toEqual(["internal", "hybrid"]);
      expect(att.getPublicKeyAlgorithm()).toBe(-7);
      expect(new Uint8Array(att.getPublicKey()!)).toHaveLength(3);
      expect(created.getClientExtensionResults()).toEqual({ credProps: { rk: true } });
      expect(created.toJSON().id).toBe("AQID");

      const asserted = (await navigator.credentials.get({
        publicKey: { challenge: new Uint8Array([5, 6]) },
      })) as unknown as PublicKeyCredential & { toJSON(): Record<string, any> };

      expect(asserted).toBeInstanceOf(MockPublicKeyCredential);
      expect(asserted.response).toBeInstanceOf(MockAssertionResponse);
      expect((asserted.response as AuthenticatorAssertionResponse).userHandle).toBeNull();
      const assertJson = asserted.toJSON();
      expect("userHandle" in assertJson.response).toBe(false);
    } finally {
      window.removeEventListener("message", bridgeReply);
      uninstall();
      Object.defineProperty(globalThis, "PublicKeyCredential", { value: prevPKC, configurable: true });
      Object.defineProperty(globalThis, "AuthenticatorAttestationResponse", { value: prevAtt, configurable: true });
      Object.defineProperty(globalThis, "AuthenticatorAssertionResponse", { value: prevAss, configurable: true });
      if (prevCreds) {
        Object.defineProperty(navigator, "credentials", prevCreds);
      }
    }
  });

  it("skips non-ECDSA/non-P-256 imported passkeys during preparePasskeyGet", async () => {
    const userKey = generateSymmetricKey();
    const rsaCipher = await encryptCipher(
      {
        id: "cipher-rsa",
        type: CipherType.Login,
        name: "Imported RSA",
        login: {
          username: "rsa@example.com",
          fido2Credentials: [
            {
              credentialId: "550e8400-e29b-41d4-a716-446655440000",
              keyType: "public-key",
              keyAlgorithm: "RSA",
              keyCurve: "P-256",
              keyValue: "AAAA",
              rpId: "rsa.example.com",
              discoverable: "true",
            },
          ],
        },
      },
      userKey,
    );
    const local = createMemoryStorage();
    const sessionMem = createMemoryStorage();
    const snap = new SnapshotStore(local);
    const sess = new SessionStore(sessionMem);
    const set = new SettingsStore(local);
    const endpoints = resolveEndpoints("https://vault.example.com");
    await snap.save({
      accountId: "acct-rsa",
      email: "rsa@example.com",
      endpoints,
      deviceIdentifier: "dev-rsa",
      kdf: { type: 0, iterations: 600000 },
      protectedKey: "2.dummy|key|mac",
      refreshToken: "r",
      lastSyncAt: "2026-04-01T00:00:00.000Z",
      syncPayload: {
        profile: { id: "acct-rsa", email: "rsa@example.com", organizations: [] },
        folders: [],
        collections: [],
        policies: [],
        ciphers: [rsaCipher],
      },
    });
    await sess.save({
      accountKey: makeAccountKey(endpoints.baseUrl, "acct-rsa"),
      accountId: "acct-rsa",
      userKey,
      orgKeys: new Map(),
      accessToken: "a",
    });
    const backend = new StandaloneBackend({
      snapshotStore: snap,
      sessionStore: sess,
      settingsStore: set,
      deviceType: 2,
    });
    const router = createMessageRouter({ runtimeId: "ext-id", backend });
    const res = await router(
      {
        type: "content/passkey-prepare-get",
        payload: { rpId: "rsa.example.com", allowCredentialIds: [] },
      },
      { id: "ext-id", frameId: 0, url: "https://rsa.example.com/login" },
    );
    expect(res).toEqual({ ok: true, data: { action: "fallback" } });
  });

  it("MAIN hook passes through non-publicKey, conditional, non-ES256, and falls back on ack timeout", async () => {
    vi.useFakeTimers();
    const origCreate = vi.fn(async () => ({ id: "native-create" }) as unknown as Credential);
    const origGet = vi.fn(async () => ({ id: "native-get" }) as unknown as Credential);

    const fakeCredentials = {
      create: origCreate,
      get: origGet,
    };
    const prevCreds = Object.getOwnPropertyDescriptor(navigator, "credentials");
    Object.defineProperty(navigator, "credentials", {
      value: fakeCredentials,
      configurable: true,
    });

    const postSpy = vi.spyOn(window, "postMessage");
    const uninstall = installPasskeyMainHook(window);

    try {
      // Non-publicKey pass-through
      await navigator.credentials.get({} as CredentialRequestOptions);
      expect(origGet).toHaveBeenCalledTimes(1);
      expect(postSpy).not.toHaveBeenCalled();

      // Conditional UI pass-through
      await navigator.credentials.get({
        mediation: "conditional",
        publicKey: { challenge: new Uint8Array([1, 2, 3]) },
      });
      expect(origGet).toHaveBeenCalledTimes(2);
      expect(postSpy).not.toHaveBeenCalled();

      // Non-ES256 create pass-through
      await navigator.credentials.create({
        publicKey: {
          rp: { name: "Test" },
          user: { id: new Uint8Array([1]), name: "u", displayName: "U" },
          challenge: new Uint8Array([2]),
          pubKeyCredParams: [{ type: "public-key", alg: -257 }],
        },
      });
      expect(origCreate).toHaveBeenCalledTimes(1);
      expect(postSpy).not.toHaveBeenCalled();

      // userVerification: "required" pass-through (create & get)
      await navigator.credentials.create({
        publicKey: {
          rp: { name: "Test" },
          user: { id: new Uint8Array([1]), name: "u", displayName: "U" },
          challenge: new Uint8Array([2]),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { userVerification: "required" },
        },
      });
      expect(origCreate).toHaveBeenCalledTimes(2);
      expect(postSpy).not.toHaveBeenCalled();

      await navigator.credentials.get({
        publicKey: {
          challenge: new Uint8Array([2]),
          userVerification: "required",
        },
      });
      expect(origGet).toHaveBeenCalledTimes(3);
      expect(postSpy).not.toHaveBeenCalled();

      // prf and largeBlob extension pass-through
      await navigator.credentials.get({
        publicKey: {
          challenge: new Uint8Array([2]),
          extensions: { prf: { eval: { first: new Uint8Array([1]) } } } as AuthenticationExtensionsClientInputs,
        },
      });
      await navigator.credentials.create({
        publicKey: {
          rp: { name: "Test" },
          user: { id: new Uint8Array([1]), name: "u", displayName: "U" },
          challenge: new Uint8Array([2]),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          extensions: { largeBlob: { support: "preferred" } } as AuthenticationExtensionsClientInputs,
        },
      });
      expect(origGet).toHaveBeenCalledTimes(4);
      expect(origCreate).toHaveBeenCalledTimes(3);
      expect(postSpy).not.toHaveBeenCalled();

      // Ack timeout (500ms) -> native fallback
      const pendingPromise = navigator.credentials.get({
        publicKey: { challenge: new Uint8Array([9, 8, 7]) },
      });
      expect(postSpy).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(500);
      const res = await pendingPromise;
      expect((res as { id: string }).id).toBe("native-get");
      expect(origGet).toHaveBeenCalledTimes(5);
    } finally {
      uninstall();
      postSpy.mockRestore();
      vi.useRealTimers();
      if (prevCreds) {
        Object.defineProperty(navigator, "credentials", prevCreds);
      }
    }
  });
});
