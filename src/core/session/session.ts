import type { BackendMode } from "../backend/types";
import { base64Decode, base64Encode, zeroBytes } from "../crypto/bytes";
import {
  symmetricKeyFromBytes,
  symmetricKeyToBytes,
  zeroSymmetricKey,
  type SymmetricKey,
} from "../crypto/symmetric";
import type { KeyValueStorage } from "../storage/snapshot";
import { isValidUriMatchMode, UriMatchMode } from "../uri/match";
import {
  isUrlBlocked,
  normalizeBlockedDomain,
  normalizeBlockedDomains,
} from "./blocked-domains";

export { isUrlBlocked, normalizeBlockedDomain, normalizeBlockedDomains };

export const SESSION_STORAGE_KEY = "govault.unlockedSession.v1";
export const SETTINGS_STORAGE_KEY = "govault.userSettings.v1";
export const AUTO_LOCK_ALARM_NAME = "govault.autoLock";

export type AutoLockTimeout = 1 | 5 | 15 | 60 | "browser_restart" | "never";

export const VALID_AUTO_LOCK_TIMEOUTS: readonly AutoLockTimeout[] = [
  1,
  5,
  15,
  60,
  "browser_restart",
  "never",
];

export interface UserSettings {
  backendMode: BackendMode;
  autoLockTimeout: AutoLockTimeout;
  lockOnIdle: boolean;
  defaultUriMatch: UriMatchMode;
  inlineAutofillEnabled: boolean;
  savePromptEnabled: boolean;
  passkeysEnabled: boolean;
  copyTotpOnAutofill: boolean;
  clipboardClearDelaySeconds: number;
  blockedDomains: string[];
}

export const DEFAULT_USER_SETTINGS: Readonly<UserSettings> = Object.freeze({
  backendMode: "standalone",
  autoLockTimeout: 15,
  lockOnIdle: true,
  defaultUriMatch: UriMatchMode.BaseDomain,
  inlineAutofillEnabled: true,
  savePromptEnabled: true,
  passkeysEnabled: true,
  copyTotpOnAutofill: false,
  clipboardClearDelaySeconds: 30,
  blockedDomains: [],
});

export interface SessionStorageAdapter extends KeyValueStorage {
  setAccessLevel?(options: {
    accessLevel: "TRUSTED_CONTEXTS" | "TRUSTED_AND_UNTRUSTED_CONTEXTS";
  }): Promise<void>;
}

export interface AlarmScheduler {
  create(name: string, alarmInfo: { delayInMinutes: number }): void | Promise<void>;
  clear(name: string): Promise<boolean> | void;
}

export interface UnlockedSession {
  accountKey: string;
  accountId: string;
  userKey: SymmetricKey;
  orgKeys: Map<string, SymmetricKey>;
  accessToken: string;
}

interface SerializedSession {
  accountKey: string;
  accountId: string;
  userKey: string;
  orgKeys: Record<string, string>;
  accessToken: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isValidAutoLockTimeout(value: unknown): value is AutoLockTimeout {
  return VALID_AUTO_LOCK_TIMEOUTS.includes(value as AutoLockTimeout);
}

export function zeroUnlockedSession(session: UnlockedSession): void {
  zeroSymmetricKey(session.userKey);
  for (const key of session.orgKeys.values()) {
    zeroSymmetricKey(key);
  }
  session.orgKeys.clear();
}

export async function configureSessionAccessLevel(
  storage: SessionStorageAdapter,
): Promise<void> {
  if (typeof storage.setAccessLevel === "function") {
    await storage.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  }
}

function encodeKey(key: SymmetricKey): string {
  const raw = symmetricKeyToBytes(key);
  try {
    return base64Encode(raw);
  } finally {
    zeroBytes(raw);
  }
}

function decodeKey(encoded: string): SymmetricKey {
  const raw = base64Decode(encoded);
  try {
    return symmetricKeyFromBytes(raw);
  } finally {
    zeroBytes(raw);
  }
}

export class SessionStore {
  private readonly storage: SessionStorageAdapter;
  private readonly storageKey: string;
  private accessLevelConfigured = false;

  constructor(storage: SessionStorageAdapter, storageKey: string = SESSION_STORAGE_KEY) {
    this.storage = storage;
    this.storageKey = storageKey;
  }

  async configureAccessLevel(): Promise<void> {
    if (this.accessLevelConfigured) {
      return;
    }
    await configureSessionAccessLevel(this.storage);
    this.accessLevelConfigured = true;
  }

  async load(): Promise<UnlockedSession | null> {
    const result = await this.storage.get(this.storageKey);
    const raw = result[this.storageKey];
    if (!isRecord(raw)) {
      return null;
    }
    if (
      typeof raw.accountKey !== "string" ||
      !raw.accountKey ||
      typeof raw.accountId !== "string" ||
      !raw.accountId ||
      typeof raw.userKey !== "string" ||
      !raw.userKey ||
      typeof raw.accessToken !== "string"
    ) {
      return null;
    }

    let userKey: SymmetricKey;
    try {
      userKey = decodeKey(raw.userKey);
    } catch {
      return null;
    }

    const orgKeys = new Map<string, SymmetricKey>();
    if (isRecord(raw.orgKeys)) {
      for (const [orgId, encoded] of Object.entries(raw.orgKeys)) {
        if (typeof encoded !== "string" || !encoded) {
          continue;
        }
        try {
          orgKeys.set(orgId, decodeKey(encoded));
        } catch {
          zeroSymmetricKey(userKey);
          for (const key of orgKeys.values()) {
            zeroSymmetricKey(key);
          }
          return null;
        }
      }
    }

    return {
      accountKey: raw.accountKey,
      accountId: raw.accountId,
      userKey,
      orgKeys,
      accessToken: raw.accessToken,
    };
  }

  async save(session: UnlockedSession): Promise<void> {
    await this.configureAccessLevel();

    const orgKeys: Record<string, string> = {};
    for (const [orgId, key] of session.orgKeys.entries()) {
      orgKeys[orgId] = encodeKey(key);
    }

    const payload: SerializedSession = {
      accountKey: session.accountKey,
      accountId: session.accountId,
      userKey: encodeKey(session.userKey),
      orgKeys,
      accessToken: session.accessToken,
    };

    await this.storage.set({ [this.storageKey]: payload });
  }

  async clear(): Promise<void> {
    await this.storage.remove(this.storageKey);
  }
}

function isValidBackendMode(value: unknown): value is BackendMode {
  return value === "standalone" || value === "native-bridge";
}

function sanitizeSettings(raw: unknown): UserSettings {
  if (!isRecord(raw)) {
    return { ...DEFAULT_USER_SETTINGS, blockedDomains: [] };
  }

  const backendMode = isValidBackendMode(raw.backendMode)
    ? raw.backendMode
    : DEFAULT_USER_SETTINGS.backendMode;

  const autoLockTimeout = isValidAutoLockTimeout(raw.autoLockTimeout)
    ? raw.autoLockTimeout
    : DEFAULT_USER_SETTINGS.autoLockTimeout;

  const lockOnIdle =
    typeof raw.lockOnIdle === "boolean" ? raw.lockOnIdle : DEFAULT_USER_SETTINGS.lockOnIdle;

  const defaultUriMatch = isValidUriMatchMode(raw.defaultUriMatch)
    ? raw.defaultUriMatch
    : DEFAULT_USER_SETTINGS.defaultUriMatch;

  const inlineAutofillEnabled =
    typeof raw.inlineAutofillEnabled === "boolean"
      ? raw.inlineAutofillEnabled
      : DEFAULT_USER_SETTINGS.inlineAutofillEnabled;

  const savePromptEnabled =
    typeof raw.savePromptEnabled === "boolean"
      ? raw.savePromptEnabled
      : DEFAULT_USER_SETTINGS.savePromptEnabled;

  const passkeysEnabled =
    typeof raw.passkeysEnabled === "boolean"
      ? raw.passkeysEnabled
      : DEFAULT_USER_SETTINGS.passkeysEnabled;

  const copyTotpOnAutofill =
    typeof raw.copyTotpOnAutofill === "boolean"
      ? raw.copyTotpOnAutofill
      : DEFAULT_USER_SETTINGS.copyTotpOnAutofill;

  const clipboardClearDelaySeconds =
    typeof raw.clipboardClearDelaySeconds === "number" &&
    Number.isInteger(raw.clipboardClearDelaySeconds) &&
    raw.clipboardClearDelaySeconds >= 0
      ? raw.clipboardClearDelaySeconds
      : DEFAULT_USER_SETTINGS.clipboardClearDelaySeconds;

  const blockedDomains = normalizeBlockedDomains(raw.blockedDomains);

  return {
    backendMode,
    autoLockTimeout,
    lockOnIdle,
    defaultUriMatch,
    inlineAutofillEnabled,
    savePromptEnabled,
    passkeysEnabled,
    copyTotpOnAutofill,
    clipboardClearDelaySeconds,
    blockedDomains,
  };
}

export class SettingsStore {
  private readonly storage: KeyValueStorage;
  private readonly storageKey: string;

  constructor(storage: KeyValueStorage, storageKey: string = SETTINGS_STORAGE_KEY) {
    this.storage = storage;
    this.storageKey = storageKey;
  }

  async load(): Promise<UserSettings> {
    const result = await this.storage.get(this.storageKey);
    return sanitizeSettings(result[this.storageKey]);
  }

  async update(patch: Partial<UserSettings>): Promise<UserSettings> {
    const current = await this.load();
    const next = sanitizeSettings({ ...current, ...patch });
    await this.storage.set({ [this.storageKey]: next });
    return next;
  }
}

export async function scheduleAutoLock(
  alarms: AlarmScheduler,
  timeout: AutoLockTimeout,
): Promise<void> {
  await alarms.clear(AUTO_LOCK_ALARM_NAME);
  if (typeof timeout === "number" && timeout > 0) {
    await alarms.create(AUTO_LOCK_ALARM_NAME, { delayInMinutes: timeout });
  }
}

export async function clearAutoLock(alarms: AlarmScheduler): Promise<void> {
  await alarms.clear(AUTO_LOCK_ALARM_NAME);
}

export function shouldLockOnIdleState(state: string, settings: UserSettings): boolean {
  return settings.lockOnIdle && state === "locked" && settings.autoLockTimeout !== "never";
}
