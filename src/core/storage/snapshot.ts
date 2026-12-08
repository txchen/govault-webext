import type { RawSyncPayload } from "../api/client";
import type { ServerEndpoints, ServerPreset } from "../api/endpoints";
import { normalizeEmail, validateKdf, type KdfConfig } from "../crypto/kdf";

export const SNAPSHOT_SCHEMA_VERSION = 1;
export const SNAPSHOT_STORAGE_KEY = "govault.vaultSnapshot.v1";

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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidPreset(value: unknown): value is ServerPreset {
  return value === "us" || value === "eu" || value === "self-hosted";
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

export class SnapshotStore {
  private readonly storage: KeyValueStorage;
  private readonly storageKey: string;

  constructor(storage: KeyValueStorage, storageKey: string = SNAPSHOT_STORAGE_KEY) {
    this.storage = storage;
    this.storageKey = storageKey;
  }

  async load(): Promise<VaultSnapshot | null> {
    const result = await this.storage.get(this.storageKey);
    const raw = result[this.storageKey];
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
      accountId: raw.accountId,
      deviceIdentifier: raw.deviceIdentifier,
      kdf,
      protectedKey: raw.protectedKey,
      refreshToken,
      lastSyncAt,
      syncPayload,
    };
  }

  async save(input: VaultSnapshotInput): Promise<VaultSnapshot> {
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
    if (!input.accountId.trim()) {
      throw new Error("Account ID is required.");
    }
    if (!input.deviceIdentifier.trim()) {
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
      accountId: input.accountId,
      deviceIdentifier: input.deviceIdentifier,
      kdf,
      protectedKey: input.protectedKey,
      refreshToken: input.refreshToken ?? null,
      lastSyncAt: input.lastSyncAt ?? null,
      syncPayload,
    };

    await this.storage.set({ [this.storageKey]: snapshot });
    return snapshot;
  }

  async clear(): Promise<void> {
    await this.storage.remove(this.storageKey);
  }
}
