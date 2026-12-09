import { describe, expect, it, vi } from "vitest";
import { DeviceType, type FetchLike, type RawSyncPayload } from "../src/core/api/client";
import { BackendError, StandaloneBackend } from "../src/core/backend/standalone";
import {
  CipherType,
  decryptCipher,
  encryptCipher,
  type CipherRecord,
} from "../src/core/crypto/cipher";
import { KdfType, type KdfConfig } from "../src/core/crypto/kdf";
import {
  encryptBytes,
  formatEncString,
  generateSymmetricKey,
  symmetricKeyToBytes,
  type SymmetricKey,
} from "../src/core/crypto/symmetric";
import { createMessageRouter } from "../src/core/messaging/protocol";
import {
  SessionStore,
  SettingsStore,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { SnapshotStore, type KeyValueStorage } from "../src/core/storage/snapshot";
import { resolveEndpoints } from "../src/core/api/endpoints";

const TEST_EMAIL = "alice@example.com";
const TEST_ACCOUNT_ID = "account-1";
const TEST_KDF: KdfConfig = { type: KdfType.PBKDF2, iterations: 5000 };
const FIXED_NOW_MS = 1_700_000_000_000;

function createStorageAdapter(): SessionStorageAdapter & { data: Map<string, unknown> } {
  const data = new Map<string, unknown>();
  return {
    data,
    async get(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      const out: Record<string, unknown> = {};
      for (const key of list) {
        if (data.has(key)) {
          out[key] = structuredClone(data.get(key));
        }
      }
      return out;
    },
    async set(items) {
      for (const [key, value] of Object.entries(items)) {
        data.set(key, structuredClone(value));
      }
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const key of list) {
        data.delete(key);
      }
    },
    async setAccessLevel() {},
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function setupUnlockedBackend(options: {
  ciphers?: CipherRecord[];
  collections?: RawSyncPayload["collections"];
  userKey?: SymmetricKey;
  orgKeys?: Map<string, SymmetricKey>;
  fetch: FetchLike;
}) {
  const localStorage: KeyValueStorage & { data: Map<string, unknown> } = createStorageAdapter();
  const sessionStorage = createStorageAdapter();
  const snapshotStore = new SnapshotStore(localStorage);
  const sessionStore = new SessionStore(sessionStorage);
  const settingsStore = new SettingsStore(localStorage);

  const userKey = options.userKey ?? generateSymmetricKey();
  const orgKeys = options.orgKeys ?? new Map<string, SymmetricKey>();

  await snapshotStore.save({
    endpoints: resolveEndpoints("https://vault.example.com"),
    email: TEST_EMAIL,
    accountId: TEST_ACCOUNT_ID,
    deviceIdentifier: "device-1",
    kdf: TEST_KDF,
    protectedKey: "2.unused|unused|unused",
    refreshToken: "refresh-1",
    lastSyncAt: "2026-01-01T00:00:00.000Z",
    syncPayload: {
      profile: {
        id: TEST_ACCOUNT_ID,
        email: TEST_EMAIL,
        organizations: [],
      },
      ciphers: options.ciphers ?? [],
      collections: options.collections ?? [],
      folders: [],
      policies: [],
      domains: null,
    },
  });

  await sessionStore.save({
    accountKey: `https://vault.example.com#${TEST_ACCOUNT_ID}`,
    accountId: TEST_ACCOUNT_ID,
    userKey,
    orgKeys,
    accessToken: "access-1",
  });

  const backend = new StandaloneBackend({
    snapshotStore,
    sessionStore,
    settingsStore,
    localStorage,
    deviceType: DeviceType.ChromeExtension,
    fetch: options.fetch,
    now: () => FIXED_NOW_MS,
  });

  return { backend, snapshotStore, sessionStore, userKey, orgKeys };
}

describe("vault write operations", () => {
  it("createLogin encrypts fields, handles 401 token rotation, and updates snapshot and cache", async () => {
    let createAttempts = 0;
    let capturedPayload: Record<string, unknown> | null = null;

    const fetchFn: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/ciphers") && init?.method === "POST") {
        createAttempts++;
        const auth = new Headers(init.headers).get("Authorization");
        if (auth === "Bearer access-1") {
          return jsonResponse({ message: "Expired" }, 401);
        }
        expect(auth).toBe("Bearer access-2");
        capturedPayload = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse({
          id: "cipher-new",
          revisionDate: "2026-03-01T00:00:00.000Z",
          ...capturedPayload,
        });
      }
      if (url.endsWith("/identity/connect/token")) {
        return jsonResponse({
          access_token: "access-2",
          refresh_token: "refresh-2",
          expires_in: 3600,
          token_type: "Bearer",
        });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const { backend, snapshotStore, userKey } = await setupUnlockedBackend({ fetch: fetchFn });

    const created = await backend.createLogin({
      name: "GitHub",
      username: "octocat",
      password: "s3cur3-password!",
      totp: "JBSWY3DPEHPK3PXP",
      uris: [{ uri: "https://github.com/login", match: 1 }],
      notes: "Work account",
    });

    expect(createAttempts).toBe(2);
    expect(created.id).toBe("cipher-new");
    expect(created.name).toBe("GitHub");
    expect(created.username).toBe("octocat");
    expect(created.password).toBe("s3cur3-password!");
    expect(created.totp).toBe("JBSWY3DPEHPK3PXP");
    expect(created.uris).toEqual([{ uri: "https://github.com/login", match: 1 }]);
    expect(created.notes).toBe("Work account");

    expect(capturedPayload).not.toBeNull();
    const wirePayload = capturedPayload as unknown as Record<string, unknown>;
    expect(wirePayload.encryptedFor).toBe(TEST_ACCOUNT_ID);
    expect(String(wirePayload.name)).toMatch(/^2\./);

    const decryptedWire = await decryptCipher(
      { id: "cipher-new", ...wirePayload } as CipherRecord,
      userKey,
    );
    expect(decryptedWire.name).toBe("GitHub");
    expect(decryptedWire.login?.password).toBe("s3cur3-password!");

    const savedSnapshot = await snapshotStore.load();
    expect(savedSnapshot?.refreshToken).toBe("refresh-2");
    expect(savedSnapshot?.syncPayload?.ciphers?.some((c) => c.id === "cipher-new")).toBe(true);

    const matches = await backend.listMatches("https://github.com/login");
    expect(matches.map((m) => m.id)).toEqual(["cipher-new"]);
  });

  it("updateLogin preserves unknown fields, cipher.key, and orgKey encryption", async () => {
    const orgKey = generateSymmetricKey();
    const cipherKey = generateSymmetricKey();
    const wrappedCipherKey = formatEncString(
      await encryptBytes(symmetricKeyToBytes(cipherKey), orgKey),
    );

    const plainExisting: CipherRecord = {
      id: "cipher-org",
      type: CipherType.Login,
      organizationId: "org-1",
      collectionIds: ["col-1"],
      encryptedFor: "other-user-id",
      attachments: [{ id: "att-1", fileName: "2.file|name|mac" }],
      data: '{"Name":"2.stale|data|mac"}',
      key: wrappedCipherKey,
      revisionDate: "2026-01-01T00:00:00.000Z",
      name: "Old Name",
      notes: "Old note",
      customTopLevel: { preserved: true },
      login: {
        username: "old-user",
        password: "old-password",
        uris: [{ uri: "https://corp.example.com" }],
        fido2Credentials: [{ credentialId: "cred-1" }],
      },
    };

    const orgKeys = new Map<string, SymmetricKey>([["org-1", orgKey]]);
    const encryptedExisting = await encryptCipher(plainExisting, generateSymmetricKey(), orgKeys);

    let capturedUpdate: Record<string, unknown> | null = null;
    const fetchFn: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/ciphers/cipher-org") && init?.method === "PUT") {
        capturedUpdate = JSON.parse(String(init.body)) as Record<string, unknown>;
        const { collectionIds: _omitted, ...serverBody } = capturedUpdate;
        return jsonResponse({
          id: "cipher-org",
          revisionDate: "2026-03-02T00:00:00.000Z",
          ...serverBody,
        });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const { backend, snapshotStore, userKey } = await setupUnlockedBackend({
      ciphers: [encryptedExisting],
      orgKeys,
      fetch: fetchFn,
    });

    const updated = await backend.updateLogin({
      id: "cipher-org",
      name: "New Name",
      username: "new-user",
      password: "new-password",
      uris: [{ uri: "https://corp.example.com/sso", match: 1 }],
      notes: "Updated note",
    });

    expect(updated.name).toBe("New Name");
    expect(updated.username).toBe("new-user");
    expect(updated.password).toBe("new-password");
    expect(capturedUpdate).not.toBeNull();
    const wireUpdate = capturedUpdate as unknown as Record<string, unknown>;
    expect(wireUpdate.encryptedFor).toBe(TEST_ACCOUNT_ID);
    expect("attachments" in wireUpdate).toBe(false);
    expect("data" in wireUpdate).toBe(false);
    expect(wireUpdate.key).toBe(wrappedCipherKey);
    expect(wireUpdate.organizationId).toBe("org-1");
    expect(wireUpdate.customTopLevel).toEqual({ preserved: true });
    const wireFido2 = (wireUpdate.login as Record<string, unknown>).fido2Credentials as Array<
      Record<string, unknown>
    >;
    expect(wireFido2).toHaveLength(1);
    expect(String(wireFido2[0]?.credentialId)).toMatch(/^2\./);

    const savedSnapshot = await snapshotStore.load();
    const savedRaw = savedSnapshot?.syncPayload?.ciphers?.find((c) => c.id === "cipher-org");
    expect(savedRaw?.collectionIds).toEqual(["col-1"]);

    const decryptedWire = await decryptCipher(
      { id: "cipher-org", ...wireUpdate } as CipherRecord,
      userKey,
      orgKeys,
    );
    expect(decryptedWire.name).toBe("New Name");
    expect(decryptedWire.login?.password).toBe("new-password");
    expect(decryptedWire.login?.fido2Credentials).toEqual([{ credentialId: "cred-1" }]);
  });

  it("updateLogin refuses hidePasswords items and unsupported v2 blobs", async () => {
    const fetchFn: FetchLike = vi.fn(async () => {
      throw new Error("Should not call API");
    });

    const userKey = generateSymmetricKey();
    const hiddenCipher = await encryptCipher(
      {
        id: "cipher-hidden",
        type: CipherType.Login,
        collectionIds: ["col-hidden"],
        name: "Hidden",
        login: { username: "u", password: "p" },
      },
      userKey,
    );
    const v2Cipher: CipherRecord = {
      id: "cipher-v2",
      type: CipherType.Login,
      name: "2.a|b|c",
      data: "2.sealed|v2|blob",
    };

    const { backend } = await setupUnlockedBackend({
      ciphers: [hiddenCipher, v2Cipher],
      collections: [{ id: "col-hidden", hidePasswords: true }],
      userKey,
      fetch: fetchFn,
    });

    await expect(
      backend.updateLogin({ id: "cipher-hidden", name: "Renamed" }),
    ).rejects.toMatchObject({ code: "PASSWORD_HIDDEN" });

    await expect(
      backend.updateLogin({ id: "cipher-v2", name: "Renamed" }),
    ).rejects.toMatchObject({ code: "UNSUPPORTED_CIPHER" });

    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("guards against concurrent lock during in-flight createLogin", async () => {
    let resolveFetch!: (res: Response) => void;
    let markFetchStarted!: () => void;
    const fetchStarted = new Promise<void>((resolve) => {
      markFetchStarted = resolve;
    });
    const fetchFn: FetchLike = async (_input, init) => {
      markFetchStarted();
      return new Promise<Response>((resolve) => {
        resolveFetch = resolve;
        void init;
      });
    };

    const { backend, snapshotStore } = await setupUnlockedBackend({ fetch: fetchFn });

    const createPromise = backend.createLogin({
      name: "In-flight",
      username: "user",
      password: "secret",
    });

    await fetchStarted;
    await backend.lock();

    resolveFetch(
      jsonResponse({
        id: "cipher-inflight",
        type: CipherType.Login,
        name: "2.a|b|c",
      }),
    );

    await expect(createPromise).rejects.toBeInstanceOf(BackendError);
    await expect(createPromise).rejects.toMatchObject({ code: "LOCKED" });

    const savedSnapshot = await snapshotStore.load();
    expect(savedSnapshot?.syncPayload?.ciphers ?? []).toHaveLength(0);
  });

  it("deleteCipher soft-deletes via API, marks deletedDate in snapshot, and removes from active cache", async () => {
    let deleteCalled = false;
    const fetchFn: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/ciphers/cipher-del/delete") && init?.method === "PUT") {
        deleteCalled = true;
        return new Response("", { status: 200 });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const { backend, snapshotStore, userKey } = await setupUnlockedBackend({ fetch: fetchFn });
    const encrypted = await encryptCipher(
      {
        id: "cipher-del",
        type: CipherType.Login,
        name: "Disposable",
        login: {
          username: "user",
          password: "pw",
          uris: [{ uri: "https://disposable.example.com" }],
        },
      },
      userKey,
    );
    const snap = (await snapshotStore.load())!;
    await snapshotStore.save({
      ...snap,
      syncPayload: { ...snap.syncPayload!, ciphers: [encrypted] },
    });

    await backend.deleteCipher("cipher-del");

    expect(deleteCalled).toBe(true);
    expect(await backend.search("")).toEqual([]);
    await expect(backend.getCipher("cipher-del")).rejects.toMatchObject({ code: "NOT_FOUND" });

    const updatedSnap = await snapshotStore.load();
    const raw = updatedSnap?.syncPayload?.ciphers?.find((c) => c.id === "cipher-del");
    expect(raw?.deletedDate).toBe(new Date(FIXED_NOW_MS).toISOString());
  });

  it("message router rejects write messages from content scripts and triggers onStateChange for privileged callers", async () => {
    const fetchFn: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/ciphers") && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse({ id: "cipher-1", ...body });
      }
      if (url.endsWith("/api/ciphers/cipher-1/delete") && init?.method === "PUT") {
        return new Response("", { status: 200 });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const { backend } = await setupUnlockedBackend({ fetch: fetchFn });
    const onStateChange = vi.fn();
    const router = createMessageRouter({
      runtimeId: "ext-id",
      extensionUrlPrefix: "chrome-extension://ext-id/",
      backend,
      onStateChange,
    });

    const contentSender = {
      id: "ext-id",
      url: "https://evil.example.com",
      tab: { id: 1, url: "https://evil.example.com" },
      frameId: 0,
    };

    for (const msg of [
      { type: "vault/create-login", input: { name: "X" } },
      { type: "vault/update-login", input: { id: "cipher-1", name: "Y" } },
      { type: "vault/delete-cipher", id: "cipher-1" },
    ]) {
      const res = await router(msg, contentSender);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("FORBIDDEN");
      }
    }

    const popupSender = { id: "ext-id", url: "chrome-extension://ext-id/popup.html" };
    const createdRes = await router(
      { type: "vault/create-login", input: { name: "Allowed" } },
      popupSender,
    );
    expect(createdRes.ok).toBe(true);

    const deleteRes = await router(
      { type: "vault/delete-cipher", id: "cipher-1" },
      popupSender,
    );
    expect(deleteRes.ok).toBe(true);
    expect(onStateChange).toHaveBeenCalledTimes(2);
  });

  it("retains a concurrently saved item in both live cache and snapshot when sync runs in parallel", async () => {
    const userKey = generateSymmetricKey();
    const existingCipher = await encryptCipher(
      {
        id: "cipher-existing",
        type: CipherType.Login,
        name: "Existing",
        login: { username: "old", password: "pw", uris: [{ uri: "https://old.example.com" }] },
      },
      userKey,
    );

    let releaseSync!: () => void;
    const syncReached = new Promise<void>((resolve) => {
      releaseSync = resolve;
    });
    let releaseSyncResponse!: () => void;
    const syncGate = new Promise<void>((resolve) => {
      releaseSyncResponse = resolve;
    });

    const fetchFn: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/sync")) {
        releaseSync();
        await syncGate;
        return jsonResponse({
          profile: { id: TEST_ACCOUNT_ID, email: TEST_EMAIL, organizations: [] },
          ciphers: [existingCipher],
          collections: [],
          folders: [],
          policies: [],
          domains: null,
        });
      }
      if (url.endsWith("/api/ciphers") && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse({
          id: "cipher-concurrent",
          revisionDate: "2026-04-01T00:00:00.000Z",
          ...body,
        });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const { backend, snapshotStore } = await setupUnlockedBackend({
      userKey,
      ciphers: [existingCipher],
      fetch: fetchFn,
    });

    const syncPromise = backend.sync();
    await syncReached;

    await backend.createLogin({
      name: "Concurrent Save",
      username: "alice",
      password: "new-password",
      uris: [{ uri: "https://new.example.com" }],
    });

    releaseSyncResponse();
    await syncPromise;

    const live = await backend.getCipher("cipher-concurrent");
    expect(live.name).toBe("Concurrent Save");

    const stored = await snapshotStore.load();
    expect(stored?.syncPayload?.ciphers?.some((c) => c.id === "cipher-concurrent")).toBe(true);

    // Also verify a save completing while sync() is already inside snapshot save / cache decryption.
    let createCounter = 0;
    const parallelFetch: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/sync")) {
        return jsonResponse({
          profile: { id: TEST_ACCOUNT_ID, email: TEST_EMAIL, organizations: [] },
          ciphers: [existingCipher],
          collections: [],
          folders: [],
          policies: [],
          domains: null,
        });
      }
      if (url.endsWith("/api/ciphers") && init?.method === "POST") {
        createCounter++;
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse({
          id: `cipher-parallel-${createCounter}`,
          revisionDate: "2026-04-02T00:00:00.000Z",
          ...body,
        });
      }
      throw new Error(`Unexpected fetch: ${init?.method} ${url}`);
    };

    const second = await setupUnlockedBackend({
      userKey,
      ciphers: [existingCipher],
      fetch: parallelFetch,
    });
    await second.backend.getCipher("cipher-existing");
    await Promise.all([
      second.backend.sync(),
      second.backend.createLogin({
        name: "Parallel Save",
        username: "bob",
        password: "pw2",
        uris: [{ uri: "https://parallel.example.com" }],
      }),
    ]);

    expect((await second.backend.getCipher("cipher-parallel-1")).name).toBe("Parallel Save");
    const secondStored = await second.snapshotStore.load();
    expect(secondStored?.syncPayload?.ciphers?.some((c) => c.id === "cipher-parallel-1")).toBe(true);
  });
});
