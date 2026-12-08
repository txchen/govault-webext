import { describe, expect, it } from "vitest";
import { US_CLOUD_ENDPOINTS, type RawSyncPayload } from "../src/core/api";
import { KdfType } from "../src/core/crypto";
import {
  ACCOUNT_REGISTRY_STORAGE_KEY,
  SNAPSHOT_SCHEMA_VERSION,
  SNAPSHOT_STORAGE_KEY,
  SnapshotStore,
  accountSnapshotStorageKey,
  makeAccountKey,
  type KeyValueStorage,
  type VaultSnapshotInput,
} from "../src/core/storage";

function createMemoryStorage(): { storage: KeyValueStorage; backing: Map<string, unknown> } {
  const backing = new Map<string, unknown>();
  const storage: KeyValueStorage = {
    async get(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      const out: Record<string, unknown> = {};
      for (const key of list) {
        if (backing.has(key)) {
          out[key] = backing.get(key);
        }
      }
      return out;
    },
    async set(items) {
      for (const [key, value] of Object.entries(items)) {
        backing.set(key, value);
      }
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const key of list) {
        backing.delete(key);
      }
    },
  };
  return { storage, backing };
}

describe("SnapshotStore", () => {
  it("round-trips encrypted snapshot, strips secret/plaintext extras, and preserves unknown cipher fields", async () => {
    const { storage, backing } = createMemoryStorage();
    const store = new SnapshotStore(storage);

    const syncPayload: RawSyncPayload = {
      profile: {
        id: "acct-1",
        email: "alice@example.com",
        key: "2.enc-user-key",
        futureProfileField: "keep",
      },
      folders: [{ id: "f-1", name: "2.enc-folder", customFolderMeta: 7 }],
      ciphers: [
        {
          id: "c-1",
          type: 1,
          name: "2.enc-name",
          login: {
            username: "2.enc-user",
            password: "2.enc-pass",
            fido2Credentials: [{ credentialId: "cred-1" }],
          },
          unknownCipherExt: { version: 9, flags: ["a", "b"] },
        },
      ],
      domains: {
        equivalentDomains: [["example.com", "example.net"]],
      },
      unknownRootField: "preserved",
    };

    const dirtyInput = {
      endpoints: US_CLOUD_ENDPOINTS,
      email: "  Alice@Example.COM ",
      accountId: "acct-1",
      deviceIdentifier: "dev-uuid-1",
      kdf: { type: KdfType.PBKDF2, iterations: 600000 },
      protectedKey: "2.enc-user-key",
      refreshToken: "refresh-token-1",
      lastSyncAt: "2026-04-01T12:00:00.000Z",
      syncPayload,
      // Runtime secrets that must never be persisted to storage.local
      masterPassword: "super-secret-password",
      userKey: new Uint8Array(64),
      accessToken: "live-access-token",
      decryptedCiphers: [{ id: "c-1", password: "plaintext-password" }],
    } as unknown as VaultSnapshotInput;

    const saved = await store.save(dirtyInput);
    expect(saved.schemaVersion).toBe(SNAPSHOT_SCHEMA_VERSION);
    expect(saved.email).toBe("alice@example.com");

    // Mutate caller's syncPayload to verify stored snapshot is isolated
    syncPayload.ciphers![0]!.unknownCipherExt = "mutated";

    const acctKey = makeAccountKey(US_CLOUD_ENDPOINTS.baseUrl, "acct-1");
    const rawStored = backing.get(accountSnapshotStorageKey(acctKey)) as Record<string, unknown>;
    expect(rawStored).toBeDefined();
    expect(backing.get(ACCOUNT_REGISTRY_STORAGE_KEY)).toBeDefined();
    expect("masterPassword" in rawStored).toBe(false);
    expect("userKey" in rawStored).toBe(false);
    expect("accessToken" in rawStored).toBe(false);
    expect("decryptedCiphers" in rawStored).toBe(false);
    expect(JSON.stringify(rawStored)).not.toContain("super-secret-password");
    expect(JSON.stringify(rawStored)).not.toContain("plaintext-password");
    expect(JSON.stringify(rawStored)).not.toContain("live-access-token");

    const loaded = await store.load();
    expect(loaded).not.toBeNull();
    expect(loaded!.schemaVersion).toBe(1);
    expect(loaded!.email).toBe("alice@example.com");
    expect(loaded!.refreshToken).toBe("refresh-token-1");
    expect(loaded!.syncPayload?.unknownRootField).toBe("preserved");
    expect(loaded!.syncPayload?.ciphers?.[0]?.unknownCipherExt).toEqual({
      version: 9,
      flags: ["a", "b"],
    });
    expect(loaded!.syncPayload?.ciphers?.[0]?.login?.fido2Credentials).toEqual([
      { credentialId: "cred-1" },
    ]);
  });

  it("wipes refreshToken, account state, and cached snapshot on clear (logout)", async () => {
    const { storage, backing } = createMemoryStorage();
    const store = new SnapshotStore(storage);

    await store.save({
      endpoints: US_CLOUD_ENDPOINTS,
      email: "alice@example.com",
      accountId: "acct-1",
      deviceIdentifier: "dev-1",
      kdf: { type: KdfType.Argon2id, iterations: 3, memory: 64, parallelism: 4 },
      protectedKey: "2.enc-key",
      refreshToken: "refresh-secret",
      lastSyncAt: "2026-04-01T12:00:00.000Z",
      syncPayload: {
        profile: { id: "acct-1", email: "alice@example.com" },
      },
    });

    expect(backing.size).toBe(2);
    await store.clear();
    expect(backing.size).toBe(0);
    expect(await store.load()).toBeNull();
  });

  it("returns null when stored schemaVersion does not match", async () => {
    const { storage, backing } = createMemoryStorage();
    const store = new SnapshotStore(storage);

    backing.set(SNAPSHOT_STORAGE_KEY, {
      schemaVersion: 999,
      email: "alice@example.com",
    });

    expect(await store.load()).toBeNull();
  });
});
