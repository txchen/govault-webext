import type { RawSyncPayload } from "../api/client";
import type { ServerEndpoints, ServerPreset } from "../api/endpoints";
import { MAX_ACCOUNTS } from "../backend/types";
import { base64Encode, utf8Encode } from "../crypto/bytes";
import { normalizeEmail, validateKdf, type KdfConfig } from "../crypto/kdf";

export { MAX_ACCOUNTS };
export const SNAPSHOT_SCHEMA_VERSION = 1;
export const ACCOUNT_REGISTRY_SCHEMA_VERSION = 1;

export const SNAPSHOT_STORAGE_KEY = "govault.vaultSnapshot.v1";
export const LEGACY_ALT_SNAPSHOT_STORAGE_KEY = "govault.snapshot.v1";
export const ACCOUNT_REGISTRY_STORAGE_KEY = "govault.accounts.v1";

export interface KeyValueStorage {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export interface VaultSnapshot {
  schemaVersion: typeof SNAPSHOT_SCHEMA_VERSION;
  endpoints: ServerEndpoints;
  email: string;
  accountId: string;
  deviceIdentifier: string;
  kdf: KdfConfig;
  protectedKey: string;
  refreshToken: string | null;
  lastSyncAt: string | null;
  syncPayload: RawSyncPayload | null;
}

export type VaultSnapshotInput = Omit<VaultSnapshot, "schemaVersion">;

export interface AccountRecord {
  key: string;
  accountId: string;
  email: string;
  serverUrl: string;
  serverLabel: string;
  lastSyncAt: string | null;
}

export interface AccountRegistry {
  schemaVersion: typeof ACCOUNT_REGISTRY_SCHEMA_VERSION;
  activeAccountKey: string | null;
  accounts: AccountRecord[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidPreset(value: unknown): value is ServerPreset {
  return value === "us" || value === "eu" || value === "self-hosted";
}

function normalizeServerUrl(serverUrl: string): string {
  return serverUrl.trim().replace(/\/+$/, "").toLowerCase();
}

export function makeAccountKey(serverUrl: string, accountId: string): string {
  return `${normalizeServerUrl(serverUrl)}#${accountId.trim()}`;
}

export function accountSnapshotStorageKey(accountKey: string): string {
  const encoded = base64Encode(utf8Encode(accountKey))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
  return `govault.snapshot.acct.${encoded}.v1`;
}

export function formatServerLabel(serverUrl: string): string {
  const trimmed = serverUrl.trim();
  if (!trimmed) {
    return "";
  }
  try {
    return new URL(trimmed).host || trimmed;
  } catch {
    return trimmed;
  }
}

export function formatAccountLabel(email: string, serverLabel: string): string {
  return serverLabel ? `${email} (${serverLabel})` : email;
}

function sanitizeEndpoints(value: unknown): ServerEndpoints | null {
  if (!isRecord(value)) {
    return null;
  }
  if (
    !isValidPreset(value.preset) ||
    typeof value.baseUrl !== "string" ||
    !value.baseUrl ||
    typeof value.apiUrl !== "string" ||
    !value.apiUrl ||
    typeof value.identityUrl !== "string" ||
    !value.identityUrl ||
    typeof value.webVaultUrl !== "string" ||
    !value.webVaultUrl
  ) {
    return null;
  }
  return {
    preset: value.preset,
    baseUrl: value.baseUrl,
    apiUrl: value.apiUrl,
    identityUrl: value.identityUrl,
    webVaultUrl: value.webVaultUrl,
  };
}

function sanitizeKdf(value: unknown): KdfConfig | null {
  if (!isRecord(value)) {
    return null;
  }
  if (typeof value.type !== "number" || typeof value.iterations !== "number") {
    return null;
  }
  const config: KdfConfig = {
    type: value.type as KdfConfig["type"],
    iterations: value.iterations,
    ...(typeof value.memory === "number" ? { memory: value.memory } : {}),
    ...(typeof value.parallelism === "number" ? { parallelism: value.parallelism } : {}),
  };
  try {
    validateKdf(config);
  } catch {
    return null;
  }
  return config;
}

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function isValidSyncPayload(value: unknown): value is RawSyncPayload {
  return isRecord(value) && isRecord(value.profile);
}

function sanitizeSyncPayload(value: unknown): RawSyncPayload | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (!isValidSyncPayload(value)) {
    return null;
  }
  return cloneJson(value);
}

function parseSnapshot(raw: unknown): VaultSnapshot | null {
  if (!isRecord(raw) || raw.schemaVersion !== SNAPSHOT_SCHEMA_VERSION) {
    return null;
  }

  const endpoints = sanitizeEndpoints(raw.endpoints);
  const kdf = sanitizeKdf(raw.kdf);
  if (
    !endpoints ||
    !kdf ||
    typeof raw.email !== "string" ||
    !raw.email.trim() ||
    typeof raw.accountId !== "string" ||
    !raw.accountId.trim() ||
    typeof raw.deviceIdentifier !== "string" ||
    !raw.deviceIdentifier.trim() ||
    typeof raw.protectedKey !== "string" ||
    !raw.protectedKey
  ) {
    return null;
  }

  const refreshToken = typeof raw.refreshToken === "string" ? raw.refreshToken : null;
  const lastSyncAt = typeof raw.lastSyncAt === "string" ? raw.lastSyncAt : null;
  let syncPayload: RawSyncPayload | null = null;
  if (raw.syncPayload !== null && raw.syncPayload !== undefined) {
    if (!isValidSyncPayload(raw.syncPayload)) {
      return null;
    }
    syncPayload = raw.syncPayload;
  }

  return {
    schemaVersion: SNAPSHOT_SCHEMA_VERSION,
    endpoints,
    email: normalizeEmail(raw.email),
    accountId: raw.accountId.trim(),
    deviceIdentifier: raw.deviceIdentifier.trim(),
    kdf,
    protectedKey: raw.protectedKey,
    refreshToken,
    lastSyncAt,
    syncPayload,
  };
}

function buildAccountRecord(snapshot: VaultSnapshot): AccountRecord {
  const key = makeAccountKey(snapshot.endpoints.baseUrl, snapshot.accountId);
  return {
    key,
    accountId: snapshot.accountId,
    email: snapshot.email,
    serverUrl: snapshot.endpoints.baseUrl,
    serverLabel: formatServerLabel(snapshot.endpoints.baseUrl),
    lastSyncAt: snapshot.lastSyncAt,
  };
}

function parseAccountRecord(raw: unknown): AccountRecord | null {
  if (!isRecord(raw)) {
    return null;
  }
  if (
    typeof raw.accountId !== "string" ||
    !raw.accountId.trim() ||
    typeof raw.email !== "string" ||
    !raw.email.trim() ||
    typeof raw.serverUrl !== "string" ||
    !raw.serverUrl.trim()
  ) {
    return null;
  }
  const accountId = raw.accountId.trim();
  const serverUrl = raw.serverUrl.trim();
  const key =
    typeof raw.key === "string" && raw.key.trim()
      ? raw.key.trim()
      : makeAccountKey(serverUrl, accountId);
  const serverLabel =
    typeof raw.serverLabel === "string" && raw.serverLabel.trim()
      ? raw.serverLabel.trim()
      : formatServerLabel(serverUrl);
  return {
    key,
    accountId,
    email: normalizeEmail(raw.email),
    serverUrl,
    serverLabel,
    lastSyncAt: typeof raw.lastSyncAt === "string" ? raw.lastSyncAt : null,
  };
}

function emptyRegistry(): AccountRegistry {
  return {
    schemaVersion: ACCOUNT_REGISTRY_SCHEMA_VERSION,
    activeAccountKey: null,
    accounts: [],
  };
}

export class SnapshotStore {
  private readonly storage: KeyValueStorage;
  private readonly legacyStorageKeys: readonly string[];
  private readonly registryStorageKey: string;

  constructor(
    storage: KeyValueStorage,
    legacyStorageKey: string = SNAPSHOT_STORAGE_KEY,
    registryStorageKey: string = ACCOUNT_REGISTRY_STORAGE_KEY,
  ) {
    this.storage = storage;
    this.legacyStorageKeys =
      legacyStorageKey === LEGACY_ALT_SNAPSHOT_STORAGE_KEY
        ? [legacyStorageKey]
        : [legacyStorageKey, LEGACY_ALT_SNAPSHOT_STORAGE_KEY];
    this.registryStorageKey = registryStorageKey;
  }

  private async loadRegistry(): Promise<AccountRegistry> {
    const result = await this.storage.get(this.registryStorageKey);
    const raw = result[this.registryStorageKey];

    if (raw !== undefined) {
      if (
        !isRecord(raw) ||
        raw.schemaVersion !== ACCOUNT_REGISTRY_SCHEMA_VERSION ||
        !Array.isArray(raw.accounts)
      ) {
        return emptyRegistry();
      }

      const seen = new Set<string>();
      const accounts: AccountRecord[] = [];
      for (const entry of raw.accounts) {
        const parsed = parseAccountRecord(entry);
        if (!parsed || seen.has(parsed.key)) {
          continue;
        }
        seen.add(parsed.key);
        accounts.push(parsed);
      }

      const rawActive = typeof raw.activeAccountKey === "string" ? raw.activeAccountKey : null;
      const activeAccountKey =
        rawActive && seen.has(rawActive) ? rawActive : (accounts[0]?.key ?? null);

      return {
        schemaVersion: ACCOUNT_REGISTRY_SCHEMA_VERSION,
        activeAccountKey,
        accounts,
      };
    }

    const legacyResult = await this.storage.get([...this.legacyStorageKeys]);
    for (const legacyKey of this.legacyStorageKeys) {
      const legacySnapshot = parseSnapshot(legacyResult[legacyKey]);
      if (!legacySnapshot) {
        continue;
      }
      const record = buildAccountRecord(legacySnapshot);
      const migrated: AccountRegistry = {
        schemaVersion: ACCOUNT_REGISTRY_SCHEMA_VERSION,
        activeAccountKey: record.key,
        accounts: [record],
      };
      await this.storage.set({
        [accountSnapshotStorageKey(record.key)]: legacySnapshot,
        [this.registryStorageKey]: migrated,
      });
      await this.storage.remove(legacyKey);
      return migrated;
    }

    return emptyRegistry();
  }

  async listAccounts(): Promise<{ activeAccountKey: string | null; accounts: AccountRecord[] }> {
    const registry = await this.loadRegistry();
    return {
      activeAccountKey: registry.activeAccountKey,
      accounts: registry.accounts.map((account) => ({ ...account })),
    };
  }

  async load(accountKey?: string): Promise<VaultSnapshot | null> {
    const registry = await this.loadRegistry();
    const targetKey = accountKey ?? registry.activeAccountKey;
    if (!targetKey) {
      return null;
    }
    if (!registry.accounts.some((account) => account.key === targetKey)) {
      return null;
    }
    const storageKey = accountSnapshotStorageKey(targetKey);
    const result = await this.storage.get(storageKey);
    return parseSnapshot(result[storageKey]);
  }

  async save(
    input: VaultSnapshotInput,
    options?: { makeActive?: boolean; requireExisting?: boolean },
  ): Promise<VaultSnapshot> {
    const endpoints = sanitizeEndpoints(input.endpoints);
    if (!endpoints) {
      throw new Error("Valid server endpoints are required.");
    }
    const kdf = sanitizeKdf(input.kdf);
    if (!kdf) {
      throw new Error("Valid KDF configuration is required.");
    }
    const email = normalizeEmail(input.email);
    if (!email) {
      throw new Error("Account email is required.");
    }
    const accountId = input.accountId.trim();
    if (!accountId) {
      throw new Error("Account ID is required.");
    }
    const deviceIdentifier = input.deviceIdentifier.trim();
    if (!deviceIdentifier) {
      throw new Error("Device identifier is required.");
    }
    if (!input.protectedKey) {
      throw new Error("Protected user key is required.");
    }

    const syncPayload = sanitizeSyncPayload(input.syncPayload);
    if (input.syncPayload !== null && syncPayload === null) {
      throw new Error("Sync payload must include a profile object.");
    }

    const snapshot: VaultSnapshot = {
      schemaVersion: SNAPSHOT_SCHEMA_VERSION,
      endpoints,
      email,
      accountId,
      deviceIdentifier,
      kdf,
      protectedKey: input.protectedKey,
      refreshToken: input.refreshToken ?? null,
      lastSyncAt: input.lastSyncAt ?? null,
      syncPayload,
    };

    const registry = await this.loadRegistry();
    const record = buildAccountRecord(snapshot);
    const existingIndex = registry.accounts.findIndex((entry) => entry.key === record.key);
    if (existingIndex < 0 && options?.requireExisting) {
      throw new Error("Account is no longer registered.");
    }
    if (existingIndex < 0 && registry.accounts.length >= MAX_ACCOUNTS) {
      throw new Error(`Maximum of ${MAX_ACCOUNTS} accounts reached.`);
    }

    const nextAccounts =
      existingIndex >= 0
        ? registry.accounts.map((entry, idx) => (idx === existingIndex ? record : entry))
        : [...registry.accounts, record];

    const nextActiveKey =
      options?.makeActive === false ? (registry.activeAccountKey ?? record.key) : record.key;

    const nextRegistry: AccountRegistry = {
      schemaVersion: ACCOUNT_REGISTRY_SCHEMA_VERSION,
      activeAccountKey: nextActiveKey,
      accounts: nextAccounts,
    };

    await this.storage.set({
      [accountSnapshotStorageKey(record.key)]: snapshot,
      [this.registryStorageKey]: nextRegistry,
    });

    return snapshot;
  }

  async setActiveAccount(accountKey: string): Promise<AccountRecord | null> {
    const registry = await this.loadRegistry();
    const target = registry.accounts.find((entry) => entry.key === accountKey);
    if (!target) {
      return null;
    }

    if (registry.activeAccountKey !== accountKey) {
      const nextRegistry: AccountRegistry = {
        schemaVersion: ACCOUNT_REGISTRY_SCHEMA_VERSION,
        activeAccountKey: accountKey,
        accounts: registry.accounts,
      };
      await this.storage.set({ [this.registryStorageKey]: nextRegistry });
    }

    return { ...target };
  }

  async removeAccount(
    accountKey?: string,
  ): Promise<{ removed: boolean; nextActiveAccountKey: string | null }> {
    const registry = await this.loadRegistry();
    const targetKey = accountKey ?? registry.activeAccountKey;
    if (!targetKey || !registry.accounts.some((entry) => entry.key === targetKey)) {
      return { removed: false, nextActiveAccountKey: registry.activeAccountKey };
    }

    const remaining = registry.accounts.filter((entry) => entry.key !== targetKey);
    const nextActiveAccountKey =
      registry.activeAccountKey === targetKey
        ? (remaining[0]?.key ?? null)
        : registry.activeAccountKey;

    if (remaining.length === 0) {
      await this.storage.remove([
        accountSnapshotStorageKey(targetKey),
        this.registryStorageKey,
        ...this.legacyStorageKeys,
      ]);
      return { removed: true, nextActiveAccountKey: null };
    }

    const nextRegistry: AccountRegistry = {
      schemaVersion: ACCOUNT_REGISTRY_SCHEMA_VERSION,
      activeAccountKey: nextActiveAccountKey,
      accounts: remaining,
    };
    await this.storage.set({ [this.registryStorageKey]: nextRegistry });
    await this.storage.remove(accountSnapshotStorageKey(targetKey));

    return { removed: true, nextActiveAccountKey };
  }

  async clear(): Promise<void> {
    const registry = await this.loadRegistry();
    const keysToRemove = [
      this.registryStorageKey,
      ...this.legacyStorageKeys,
      ...registry.accounts.map((entry) => accountSnapshotStorageKey(entry.key)),
    ];
    await this.storage.remove(keysToRemove);
  }
}
