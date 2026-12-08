import { describe, expect, it, vi } from "vitest";
import { DeviceType, type FetchLike, type RawSyncPayload } from "../src/core/api/client";
import { EU_CLOUD_ENDPOINTS, US_CLOUD_ENDPOINTS, resolveEndpoints } from "../src/core/api/endpoints";
import { BackendError, StandaloneBackend } from "../src/core/backend/standalone";
import { KdfType, deriveMasterKey } from "../src/core/crypto/kdf";
import {
  encryptBytes,
  encryptString,
  formatEncString,
  generateSymmetricKey,
  stretchMasterKey,
  symmetricKeyToBytes,
} from "../src/core/crypto/symmetric";
import { PendingSaveStore } from "../src/core/messaging/pending-save";
import { createMessageRouter } from "../src/core/messaging/protocol";
import {
  AUTO_LOCK_ALARM_NAME,
  SessionStore,
  SettingsStore,
  type AlarmScheduler,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import {
  ACCOUNT_REGISTRY_STORAGE_KEY,
  LEGACY_ALT_SNAPSHOT_STORAGE_KEY,
  MAX_ACCOUNTS,
  SNAPSHOT_SCHEMA_VERSION,
  SNAPSHOT_STORAGE_KEY,
  SnapshotStore,
  accountSnapshotStorageKey,
  makeAccountKey,
  type KeyValueStorage,
  type VaultSnapshot,
} from "../src/core/storage/snapshot";

const TEST_KDF = { type: KdfType.PBKDF2, iterations: 5000 } as const;

function createMemoryStorage(): {
  storage: SessionStorageAdapter;
  backing: Map<string, unknown>;
  getSpy: ReturnType<typeof vi.fn>;
} {
  const backing = new Map<string, unknown>();
  const getSpy = vi.fn(async (keys: string | string[]) => {
    const list = Array.isArray(keys) ? keys : [keys];
    const out: Record<string, unknown> = {};
    for (const key of list) {
      if (backing.has(key)) {
        out[key] = structuredClone(backing.get(key));
      }
    }
    return out;
  });

  const storage: SessionStorageAdapter = {
    get: getSpy,
    async set(items) {
      for (const [key, value] of Object.entries(items)) {
        backing.set(key, structuredClone(value));
      }
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const key of list) {
        backing.delete(key);
      }
    },
    async setAccessLevel() {},
  };

  return { storage, backing, getSpy };
}

async function makeProtectedKey(email: string, password: string) {
  const masterKey = await deriveMasterKey(password, email, TEST_KDF);
  const stretched = await stretchMasterKey(masterKey);
  const userKey = generateSymmetricKey();
  const protectedKey = formatEncString(
    await encryptBytes(symmetricKeyToBytes(userKey), stretched),
  );
  return { userKey, protectedKey };
}

function makeFakeFetch(accounts: Array<{
  serverBaseUrl: string;
  email: string;
  accountId: string;
  protectedKey: string;
  cipherName: string;
  userKey: Awaited<ReturnType<typeof makeProtectedKey>>["userKey"];
}>): FetchLike {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    const match = accounts.find((acct) => url.startsWith(acct.serverBaseUrl) || (
      acct.serverBaseUrl === US_CLOUD_ENDPOINTS.baseUrl &&
      (url.startsWith(US_CLOUD_ENDPOINTS.identityUrl) || url.startsWith(US_CLOUD_ENDPOINTS.apiUrl))
    ) || (
      acct.serverBaseUrl === EU_CLOUD_ENDPOINTS.baseUrl &&
      (url.startsWith(EU_CLOUD_ENDPOINTS.identityUrl) || url.startsWith(EU_CLOUD_ENDPOINTS.apiUrl))
    ));

    if (url.includes("/accounts/prelogin")) {
      return new Response(
        JSON.stringify({ kdf: TEST_KDF.type, kdfIterations: TEST_KDF.iterations }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/connect/token")) {
      const bodyText = typeof init?.body === "string" ? init.body : "";
      const params = new URLSearchParams(bodyText);
      const email = params.get("username")?.toLowerCase();
      const target = accounts.find((acct) => acct.email === email) ?? match;
      if (!target) {
        return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
      }
      return new Response(
        JSON.stringify({
          access_token: `access-${target.accountId}-${target.serverBaseUrl}`,
          refresh_token: `refresh-${target.accountId}`,
          expires_in: 3600,
          token_type: "Bearer",
          Key: target.protectedKey,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/sync")) {
      const authHeader =
        init?.headers instanceof Headers
          ? init.headers.get("Authorization")
          : (init?.headers as Record<string, string> | undefined)?.Authorization;
      const target =
        accounts.find((acct) => authHeader === `Bearer access-${acct.accountId}-${acct.serverBaseUrl}`) ??
        match;
      if (!target) {
        return new Response(JSON.stringify({ message: "Unauthorized" }), { status: 401 });
      }
      const encName = await encryptString(target.cipherName, target.userKey);
      const payload: RawSyncPayload = {
        profile: {
          id: target.accountId,
          email: target.email,
          key: target.protectedKey,
          organizations: [],
        },
        ciphers: [
          {
            id: `cipher-${target.accountId}`,
            type: 1,
            name: encName,
            revisionDate: "2026-04-01T00:00:00.000Z",
            login: { username: null, password: null, uris: [] },
          },
        ],
        folders: [],
        collections: [],
        policies: [],
        domains: null,
      };
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response("Not found", { status: 404 });
  };
}

describe("multi-account storage and migration", () => {
  it("migrates legacy single-account snapshots from both legacy keys with zero data loss", async () => {
    for (const legacyKey of [SNAPSHOT_STORAGE_KEY, LEGACY_ALT_SNAPSHOT_STORAGE_KEY]) {
      const { storage, backing } = createMemoryStorage();
      const legacySnapshot: VaultSnapshot = {
        schemaVersion: SNAPSHOT_SCHEMA_VERSION,
        endpoints: US_CLOUD_ENDPOINTS,
        email: "legacy@example.com",
        accountId: "legacy-id",
        deviceIdentifier: "dev-legacy",
        kdf: TEST_KDF,
        protectedKey: "2.legacy-key",
        refreshToken: "legacy-refresh",
        lastSyncAt: "2026-04-01T00:00:00.000Z",
        syncPayload: {
          profile: { id: "legacy-id", email: "legacy@example.com" },
          ciphers: [],
        },
      };
      backing.set(legacyKey, legacySnapshot);

      const store = new SnapshotStore(storage);
      const { activeAccountKey, accounts } = await store.listAccounts();
      const expectedKey = makeAccountKey(US_CLOUD_ENDPOINTS.baseUrl, "legacy-id");

      expect(activeAccountKey).toBe(expectedKey);
      expect(accounts).toHaveLength(1);
      expect(accounts[0]).toMatchObject({
        key: expectedKey,
        email: "legacy@example.com",
        serverLabel: "bitwarden.com",
      });
      expect(backing.has(legacyKey)).toBe(false);
      expect(backing.has(ACCOUNT_REGISTRY_STORAGE_KEY)).toBe(true);
      expect(backing.has(accountSnapshotStorageKey(expectedKey))).toBe(true);

      const loaded = await store.load();
      expect(loaded?.refreshToken).toBe("legacy-refresh");
      expect(loaded?.email).toBe("legacy@example.com");
    }
  });

  it("isolates cloned servers with identical accountIds and never reads other vaults when listing or switching", async () => {
    const { storage, backing, getSpy } = createMemoryStorage();
    const store = new SnapshotStore(storage);

    const serverA = resolveEndpoints("https://vault-a.example.com");
    const serverB = resolveEndpoints("https://vault-b.example.com");
    const sharedId = "00000000-0000-0000-0000-000000000001";

    await store.save({
      endpoints: serverA,
      email: "alice@example.com",
      accountId: sharedId,
      deviceIdentifier: "dev-1",
      kdf: TEST_KDF,
      protectedKey: "2.key-a",
      refreshToken: "refresh-a",
      lastSyncAt: "2026-04-01T00:00:00.000Z",
      syncPayload: { profile: { id: sharedId, email: "alice@example.com" }, ciphers: [] },
    });

    await store.save({
      endpoints: serverB,
      email: "alice@example.com",
      accountId: sharedId,
      deviceIdentifier: "dev-1",
      kdf: TEST_KDF,
      protectedKey: "2.key-b",
      refreshToken: "refresh-b",
      lastSyncAt: "2026-04-01T00:00:00.000Z",
      syncPayload: { profile: { id: sharedId, email: "alice@example.com" }, ciphers: [] },
    });

    const keyA = makeAccountKey(serverA.baseUrl, sharedId);
    const keyB = makeAccountKey(serverB.baseUrl, sharedId);
    expect(keyA).not.toBe(keyB);
    expect(backing.has(accountSnapshotStorageKey(keyA))).toBe(true);
    expect(backing.has(accountSnapshotStorageKey(keyB))).toBe(true);

    getSpy.mockClear();
    const listed = await store.listAccounts();
    expect(listed.accounts).toHaveLength(2);
    expect(listed.activeAccountKey).toBe(keyB);

    await store.setActiveAccount(keyA);

    const requestedKeys = getSpy.mock.calls.flatMap((call) =>
      Array.isArray(call[0]) ? call[0] : [call[0]],
    );
    expect(requestedKeys.every((k) => k === ACCOUNT_REGISTRY_STORAGE_KEY)).toBe(true);

    const loadedA = await store.load();
    expect(loadedA?.protectedKey).toBe("2.key-a");
    expect(loadedA?.endpoints.baseUrl).toBe("https://vault-a.example.com");
  });
});

describe("StandaloneBackend multi-account lifecycle and security", () => {
  it("enforces the 5-account limit and updates duplicate (serverUrl, accountId) in place", async () => {
    const local = createMemoryStorage();
    const session = createMemoryStorage();
    const alarmsCleared: string[] = [];
    const alarms: AlarmScheduler = {
      create() {},
      async clear(name) {
        alarmsCleared.push(name);
        return true;
      },
    };

    const specs = await Promise.all(
      Array.from({ length: 6 }, async (_, idx) => {
        const email = `user${idx + 1}@example.com`;
        const { userKey, protectedKey } = await makeProtectedKey(email, "pass-1234");
        return {
          serverBaseUrl: US_CLOUD_ENDPOINTS.baseUrl,
          email,
          accountId: `acct-${idx + 1}`,
          protectedKey,
          cipherName: `Item ${idx + 1}`,
          userKey,
        };
      }),
    );

    const backend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(local.storage),
      sessionStore: new SessionStore(session.storage),
      settingsStore: new SettingsStore(local.storage),
      localStorage: local.storage,
      deviceType: DeviceType.ChromeExtension,
      alarms,
      fetch: makeFakeFetch(specs),
    });

    for (let i = 0; i < MAX_ACCOUNTS; i++) {
      const res = await backend.login({
        server: "us",
        email: specs[i]!.email,
        masterPassword: "pass-1234",
      });
      expect(res.status).toBe("authenticated");
    }

    const statusAt5 = await backend.getStatus();
    expect(statusAt5.accounts).toHaveLength(5);

    await expect(
      backend.login({
        server: "us",
        email: specs[5]!.email,
        masterPassword: "pass-1234",
      }),
    ).rejects.toMatchObject({ code: "ACCOUNT_LIMIT" });

    // Signing into an already-registered account updates in place rather than duplicating.
    const reLogin = await backend.login({
      server: "us",
      email: specs[0]!.email,
      masterPassword: "pass-1234",
    });
    expect(reLogin.status).toBe("authenticated");
    const statusAfterReLogin = await backend.getStatus();
    expect(statusAfterReLogin.accounts).toHaveLength(5);
    expect(statusAfterReLogin.email).toBe("user1@example.com");
    expect(alarmsCleared).toContain(AUTO_LOCK_ALARM_NAME);
  });

  it("locks on switch, clears session, pending saves, and auto-lock alarm", async () => {
    const local = createMemoryStorage();
    const session = createMemoryStorage();
    const pendingSaves = new PendingSaveStore();
    const alarmsCleared: string[] = [];
    const alarms: AlarmScheduler = {
      create() {},
      async clear(name) {
        alarmsCleared.push(name);
        return true;
      },
    };

    const acctA = await makeProtectedKey("alice@example.com", "pass-a");
    const acctB = await makeProtectedKey("bob@example.com", "pass-b");
    const specs = [
      {
        serverBaseUrl: US_CLOUD_ENDPOINTS.baseUrl,
        email: "alice@example.com",
        accountId: "id-a",
        protectedKey: acctA.protectedKey,
        cipherName: "Alice Login",
        userKey: acctA.userKey,
      },
      {
        serverBaseUrl: EU_CLOUD_ENDPOINTS.baseUrl,
        email: "bob@example.com",
        accountId: "id-b",
        protectedKey: acctB.protectedKey,
        cipherName: "Bob Login",
        userKey: acctB.userKey,
      },
    ];

    const backend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(local.storage),
      sessionStore: new SessionStore(session.storage),
      settingsStore: new SettingsStore(local.storage),
      localStorage: local.storage,
      deviceType: DeviceType.ChromeExtension,
      alarms,
      fetch: makeFakeFetch(specs),
      onLock: () => pendingSaves.clearAll(),
    });

    await backend.login({ server: "us", email: "alice@example.com", masterPassword: "pass-a" });
    await backend.login({ server: "eu", email: "bob@example.com", masterPassword: "pass-b" });

    pendingSaves.set(1, {
      mode: "create",
      url: "https://example.com/login",
      host: "example.com",
      username: "bob",
      itemName: "example.com",
      password: "secret",
    });
    expect(pendingSaves.size).toBe(1);
    expect(session.backing.size).toBe(1);

    alarmsCleared.length = 0;
    const keyA = makeAccountKey(US_CLOUD_ENDPOINTS.baseUrl, "id-a");
    const switched = await backend.switchAccount(keyA);

    expect(switched.state).toBe("locked");
    expect(switched.activeAccountKey).toBe(keyA);
    expect(switched.accountLabel).toBe("alice@example.com (bitwarden.com)");
    expect(switched.accounts).toEqual([
      expect.objectContaining({
        key: keyA,
        label: "alice@example.com (bitwarden.com)",
        active: true,
      }),
      expect.objectContaining({
        label: "bob@example.com (bitwarden.eu)",
        active: false,
      }),
    ]);
    expect(session.backing.size).toBe(0);
    expect(pendingSaves.size).toBe(0);
    expect(alarmsCleared).toContain(AUTO_LOCK_ALARM_NAME);
  });

  it("never applies Account A's session key to Account B across a Service Worker restart even with identical accountId", async () => {
    const local = createMemoryStorage();
    const session = createMemoryStorage();
    const snapshotStore = new SnapshotStore(local.storage);
    const sessionStore = new SessionStore(session.storage);

    const serverA = resolveEndpoints("https://clone-a.example.com");
    const serverB = resolveEndpoints("https://clone-b.example.com");
    const sharedId = "cloned-uuid";
    const keyA = makeAccountKey(serverA.baseUrl, sharedId);
    const keyB = makeAccountKey(serverB.baseUrl, sharedId);

    const credsA = await makeProtectedKey("same@example.com", "pass-a");
    const credsB = await makeProtectedKey("same@example.com", "pass-b");

    await snapshotStore.save({
      endpoints: serverA,
      email: "same@example.com",
      accountId: sharedId,
      deviceIdentifier: "dev-1",
      kdf: TEST_KDF,
      protectedKey: credsA.protectedKey,
      refreshToken: null,
      lastSyncAt: "2026-04-01T00:00:00.000Z",
      syncPayload: { profile: { id: sharedId, email: "same@example.com" }, ciphers: [] },
    });
    await snapshotStore.save({
      endpoints: serverB,
      email: "same@example.com",
      accountId: sharedId,
      deviceIdentifier: "dev-1",
      kdf: TEST_KDF,
      protectedKey: credsB.protectedKey,
      refreshToken: null,
      lastSyncAt: "2026-04-01T00:00:00.000Z",
      syncPayload: { profile: { id: sharedId, email: "same@example.com" }, ciphers: [] },
    });

    // Session storage still holds Account A's unlocked session, while active account is Account B.
    await sessionStore.save({
      accountKey: keyA,
      accountId: sharedId,
      userKey: credsA.userKey,
      orgKeys: new Map(),
      accessToken: "token-a",
    });

    // Simulate Service Worker restart with fresh StandaloneBackend.
    const restartedBackend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(local.storage),
      sessionStore: new SessionStore(session.storage),
      settingsStore: new SettingsStore(local.storage),
      deviceType: DeviceType.ChromeExtension,
    });

    const status = await restartedBackend.getStatus();
    expect(status.activeAccountKey).toBe(keyB);
    expect(status.state).toBe("locked");
    expect(session.backing.size).toBe(0);

    await expect(restartedBackend.search("")).rejects.toMatchObject({ code: "LOCKED" });
  });

  it("aborts in-flight sync and requestUnlock when switchAccount runs concurrently", async () => {
    const local = createMemoryStorage();
    const session = createMemoryStorage();
    const acctA = await makeProtectedKey("alice@example.com", "pass-a");
    const acctB = await makeProtectedKey("bob@example.com", "pass-b");
    const keyA = makeAccountKey(US_CLOUD_ENDPOINTS.baseUrl, "id-a");
    const keyB = makeAccountKey(EU_CLOUD_ENDPOINTS.baseUrl, "id-b");

    let releaseSync!: () => void;
    let releaseRefresh!: () => void;
    let syncInFlight = false;
    let refreshInFlight = false;

    const baseFetch = makeFakeFetch([
      {
        serverBaseUrl: US_CLOUD_ENDPOINTS.baseUrl,
        email: "alice@example.com",
        accountId: "id-a",
        protectedKey: acctA.protectedKey,
        cipherName: "Alice",
        userKey: acctA.userKey,
      },
      {
        serverBaseUrl: EU_CLOUD_ENDPOINTS.baseUrl,
        email: "bob@example.com",
        accountId: "id-b",
        protectedKey: acctB.protectedKey,
        cipherName: "Bob",
        userKey: acctB.userKey,
      },
    ]);

    let blockNextSync = false;
    let blockNextRefresh = false;

    const racingFetch: FetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (blockNextSync && url.includes("/sync")) {
        blockNextSync = false;
        syncInFlight = true;
        await new Promise<void>((resolve) => {
          releaseSync = resolve;
        });
      }
      if (blockNextRefresh && url.includes("/connect/token")) {
        blockNextRefresh = false;
        refreshInFlight = true;
        await new Promise<void>((resolve) => {
          releaseRefresh = resolve;
        });
        return new Response(
          JSON.stringify({
            access_token: "refreshed-access-a",
            refresh_token: "refreshed-refresh-a",
            expires_in: 3600,
            token_type: "Bearer",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return baseFetch(input, init);
    };

    const backend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(local.storage),
      sessionStore: new SessionStore(session.storage),
      settingsStore: new SettingsStore(local.storage),
      localStorage: local.storage,
      deviceType: DeviceType.ChromeExtension,
      fetch: racingFetch,
    });

    await backend.login({ server: "eu", email: "bob@example.com", masterPassword: "pass-b" });
    await backend.login({ server: "us", email: "alice@example.com", masterPassword: "pass-a" });

    // 1. In-flight sync on Account A interrupted by switchAccount(keyB).
    blockNextSync = true;
    const syncPromise = backend.sync();
    while (!syncInFlight) {
      await Promise.resolve();
    }
    const switchedDuringSync = await backend.switchAccount(keyB);
    expect(switchedDuringSync.activeAccountKey).toBe(keyB);
    expect(switchedDuringSync.state).toBe("locked");

    releaseSync();
    await expect(syncPromise).rejects.toMatchObject({ code: "LOCKED" });

    const afterSyncAbort = await backend.getStatus();
    expect(afterSyncAbort.activeAccountKey).toBe(keyB);
    expect(afterSyncAbort.state).toBe("locked");
    expect(session.backing.size).toBe(0);

    // 2. In-flight requestUnlock on Account A interrupted by switchAccount(keyB).
    await backend.switchAccount(keyA);
    blockNextRefresh = true;
    const unlockPromise = backend.requestUnlock({ masterPassword: "pass-a" });
    while (!refreshInFlight) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    const switchedDuringUnlock = await backend.switchAccount(keyB);
    expect(switchedDuringUnlock.activeAccountKey).toBe(keyB);

    releaseRefresh();
    await expect(unlockPromise).rejects.toMatchObject({ code: "LOCKED" });

    const afterUnlockAbort = await backend.getStatus();
    expect(afterUnlockAbort.activeAccountKey).toBe(keyB);
    expect(afterUnlockAbort.state).toBe("locked");
    expect(session.backing.size).toBe(0);
  });

  it("handles logout to remaining locked account and transitions to signed_out when last account is removed", async () => {
    const local = createMemoryStorage();
    const session = createMemoryStorage();
    const acctA = await makeProtectedKey("alice@example.com", "pass-a");
    const acctB = await makeProtectedKey("bob@example.com", "pass-b");
    const specs = [
      {
        serverBaseUrl: US_CLOUD_ENDPOINTS.baseUrl,
        email: "alice@example.com",
        accountId: "id-a",
        protectedKey: acctA.protectedKey,
        cipherName: "Alice",
        userKey: acctA.userKey,
      },
      {
        serverBaseUrl: EU_CLOUD_ENDPOINTS.baseUrl,
        email: "bob@example.com",
        accountId: "id-b",
        protectedKey: acctB.protectedKey,
        cipherName: "Bob",
        userKey: acctB.userKey,
      },
    ];

    const backend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(local.storage),
      sessionStore: new SessionStore(session.storage),
      settingsStore: new SettingsStore(local.storage),
      localStorage: local.storage,
      deviceType: DeviceType.ChromeExtension,
      fetch: makeFakeFetch(specs),
    });

    await backend.login({ server: "us", email: "alice@example.com", masterPassword: "pass-a" });
    await backend.login({ server: "eu", email: "bob@example.com", masterPassword: "pass-b" });

    // Logout active account (Bob): switches to Alice in locked state.
    const afterFirstLogout = await backend.logout();
    expect(afterFirstLogout.state).toBe("locked");
    expect(afterFirstLogout.email).toBe("alice@example.com");
    expect(afterFirstLogout.accounts).toHaveLength(1);
    expect(session.backing.size).toBe(0);

    // Logout remaining account (Alice): transitions to signed_out.
    const afterLastLogout = await backend.logout();
    expect(afterLastLogout.state).toBe("signed_out");
    expect(afterLastLogout.accounts).toEqual([]);
  });

  it("rejects vault/switch-account and vault/remove-account from content scripts and triggers onStateChange for privileged callers", async () => {
    const local = createMemoryStorage();
    const session = createMemoryStorage();
    const pendingSaves = new PendingSaveStore();
    const onStateChange = vi.fn();

    const acctA = await makeProtectedKey("alice@example.com", "pass-a");
    const acctB = await makeProtectedKey("bob@example.com", "pass-b");
    const backend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(local.storage),
      sessionStore: new SessionStore(session.storage),
      settingsStore: new SettingsStore(local.storage),
      localStorage: local.storage,
      deviceType: DeviceType.ChromeExtension,
      fetch: makeFakeFetch([
        {
          serverBaseUrl: US_CLOUD_ENDPOINTS.baseUrl,
          email: "alice@example.com",
          accountId: "id-a",
          protectedKey: acctA.protectedKey,
          cipherName: "Alice",
          userKey: acctA.userKey,
        },
        {
          serverBaseUrl: EU_CLOUD_ENDPOINTS.baseUrl,
          email: "bob@example.com",
          accountId: "id-b",
          protectedKey: acctB.protectedKey,
          cipherName: "Bob",
          userKey: acctB.userKey,
        },
      ]),
      onLock: () => pendingSaves.clearAll(),
    });

    await backend.login({ server: "us", email: "alice@example.com", masterPassword: "pass-a" });
    await backend.login({ server: "eu", email: "bob@example.com", masterPassword: "pass-b" });

    const router = createMessageRouter({
      runtimeId: "ext-1",
      extensionUrlPrefix: "chrome-extension://ext-1/",
      backend,
      pendingSaves,
      onStateChange,
    });

    const keyA = makeAccountKey(US_CLOUD_ENDPOINTS.baseUrl, "id-a");

    const contentSwitch = await router(
      { type: "vault/switch-account", accountKey: keyA },
      { id: "ext-1", tab: { id: 9, url: "https://evil.example" }, url: "https://evil.example" },
    );
    expect(contentSwitch).toEqual({
      ok: false,
      error: {
        code: "FORBIDDEN",
        message: "Content scripts cannot call privileged endpoints.",
      },
    });

    const contentRemove = await router(
      { type: "vault/remove-account", accountKey: keyA },
      { id: "ext-1", tab: { id: 9, url: "https://evil.example" }, url: "https://evil.example" },
    );
    expect(contentRemove.ok).toBe(false);
    if (!contentRemove.ok) {
      expect(contentRemove.error.code).toBe("FORBIDDEN");
    }

    const privSwitch = await router(
      { type: "vault/switch-account", accountKey: keyA },
      { id: "ext-1" },
    );
    expect(privSwitch.ok).toBe(true);
    expect(onStateChange).toHaveBeenCalledTimes(1);

    const privRemove = await router(
      { type: "vault/remove-account", accountKey: keyA },
      { id: "ext-1" },
    );
    expect(privRemove.ok).toBe(true);
    expect(onStateChange).toHaveBeenCalledTimes(2);
    expect(BackendError).toBeDefined();
  });
});
