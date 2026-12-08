import { describe, expect, it, vi } from "vitest";
import { generateSymmetricKey, symmetricKeyToBytes } from "../src/core/crypto/symmetric";
import {
  AUTO_LOCK_ALARM_NAME,
  DEFAULT_USER_SETTINGS,
  SessionStore,
  SettingsStore,
  clearAutoLock,
  scheduleAutoLock,
  shouldLockOnIdleState,
  zeroUnlockedSession,
  type AlarmScheduler,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { UriMatchMode } from "../src/core/uri/match";

function createMemoryStorage(options?: {
  withAccessLevel?: boolean;
}): {
  adapter: SessionStorageAdapter;
  data: Map<string, unknown>;
  setAccessLevelSpy?: ReturnType<typeof vi.fn>;
} {
  const data = new Map<string, unknown>();
  const setAccessLevelSpy = options?.withAccessLevel ? vi.fn(async () => {}) : undefined;

  const adapter: SessionStorageAdapter = {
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
    ...(setAccessLevelSpy ? { setAccessLevel: setAccessLevelSpy } : {}),
  };

  return { adapter, data, setAccessLevelSpy };
}

describe("SessionStore", () => {
  it("persists keys across simulated Service Worker restarts and clears on lock", async () => {
    const { adapter, data, setAccessLevelSpy } = createMemoryStorage({ withAccessLevel: true });
    const storeA = new SessionStore(adapter);

    const userKey = generateSymmetricKey();
    const orgKey = generateSymmetricKey();
    const expectedUserBytes = new Uint8Array(symmetricKeyToBytes(userKey));
    const expectedOrgBytes = new Uint8Array(symmetricKeyToBytes(orgKey));

    await storeA.save({
      accountKey: "https://bitwarden.com#user-1",
      accountId: "user-1",
      userKey,
      orgKeys: new Map([["org-1", orgKey]]),
      accessToken: "tok-123",
    });

    expect(setAccessLevelSpy).toHaveBeenCalledWith({ accessLevel: "TRUSTED_CONTEXTS" });

    // Simulate Service Worker restart with a fresh SessionStore instance.
    const storeB = new SessionStore(adapter);
    const loaded = await storeB.load();
    expect(loaded).not.toBeNull();
    expect(loaded!.accountKey).toBe("https://bitwarden.com#user-1");
    expect(loaded!.accountId).toBe("user-1");
    expect(loaded!.accessToken).toBe("tok-123");
    expect(symmetricKeyToBytes(loaded!.userKey)).toEqual(expectedUserBytes);
    expect(symmetricKeyToBytes(loaded!.orgKeys.get("org-1")!)).toEqual(expectedOrgBytes);

    zeroUnlockedSession(loaded!);
    expect(loaded!.userKey.enc.every((b) => b === 0)).toBe(true);
    expect(loaded!.orgKeys.size).toBe(0);

    await storeB.clear();
    expect(data.size).toBe(0);
    expect(await storeB.load()).toBeNull();
  });

  it("works on Firefox where storage.session.setAccessLevel is absent", async () => {
    const { adapter } = createMemoryStorage({ withAccessLevel: false });
    const store = new SessionStore(adapter);

    await expect(store.configureAccessLevel()).resolves.toBeUndefined();
    await store.save({
      accountKey: "https://bitwarden.com#user-ff",
      accountId: "user-ff",
      userKey: generateSymmetricKey(),
      orgKeys: new Map(),
      accessToken: "tok-ff",
    });

    const loaded = await store.load();
    expect(loaded?.accountId).toBe("user-ff");
    expect(loaded?.accessToken).toBe("tok-ff");
  });
});

describe("SettingsStore and auto-lock helpers", () => {
  it("loads defaults and persists validated updates", async () => {
    const { adapter } = createMemoryStorage();
    const settings = new SettingsStore(adapter);

    expect(await settings.load()).toEqual(DEFAULT_USER_SETTINGS);

    const updated = await settings.update({
      autoLockTimeout: 5,
      lockOnIdle: false,
      defaultUriMatch: UriMatchMode.Host,
      inlineAutofillEnabled: false,
      savePromptEnabled: false,
      passkeysEnabled: false,
      copyTotpOnAutofill: true,
      clipboardClearDelaySeconds: 45,
    });

    expect(updated).toEqual({
      backendMode: "standalone",
      autoLockTimeout: 5,
      lockOnIdle: false,
      defaultUriMatch: UriMatchMode.Host,
      inlineAutofillEnabled: false,
      savePromptEnabled: false,
      passkeysEnabled: false,
      copyTotpOnAutofill: true,
      clipboardClearDelaySeconds: 45,
      blockedDomains: [],
    });
    expect(await settings.load()).toEqual(updated);

    const sanitized = await settings.update({
      backendMode: "invalid" as unknown as "standalone",
      inlineAutofillEnabled: "invalid" as unknown as boolean,
      savePromptEnabled: "invalid" as unknown as boolean,
      passkeysEnabled: "invalid" as unknown as boolean,
    });
    expect(sanitized.backendMode).toBe("standalone");
    expect(sanitized.inlineAutofillEnabled).toBe(true);
    expect(sanitized.savePromptEnabled).toBe(true);
    expect(sanitized.passkeysEnabled).toBe(true);
  });

  it("schedules and clears auto-lock alarms without polling", async () => {
    const created: Array<{ name: string; delayInMinutes: number }> = [];
    const cleared: string[] = [];
    const alarms: AlarmScheduler = {
      create(name, info) {
        created.push({ name, delayInMinutes: info.delayInMinutes });
      },
      async clear(name) {
        cleared.push(name);
        return true;
      },
    };

    await scheduleAutoLock(alarms, 15);
    expect(created).toEqual([{ name: AUTO_LOCK_ALARM_NAME, delayInMinutes: 15 }]);

    await scheduleAutoLock(alarms, "browser_restart");
    expect(created).toHaveLength(1);
    expect(cleared).toEqual([AUTO_LOCK_ALARM_NAME, AUTO_LOCK_ALARM_NAME]);

    await clearAutoLock(alarms);
    expect(cleared).toHaveLength(3);
  });

  it("evaluates idle lock states based on OS lock only", () => {
    const lockEnabled = { ...DEFAULT_USER_SETTINGS, lockOnIdle: true, autoLockTimeout: 15 as const };
    const lockNever = {
      ...DEFAULT_USER_SETTINGS,
      lockOnIdle: true,
      autoLockTimeout: "never" as const,
    };
    const lockDisabled = { ...DEFAULT_USER_SETTINGS, lockOnIdle: false };

    expect(shouldLockOnIdleState("locked", lockEnabled)).toBe(true);
    expect(shouldLockOnIdleState("idle", lockEnabled)).toBe(false);
    expect(shouldLockOnIdleState("active", lockEnabled)).toBe(false);

    expect(shouldLockOnIdleState("locked", lockNever)).toBe(false);
    expect(shouldLockOnIdleState("idle", lockNever)).toBe(false);

    expect(shouldLockOnIdleState("locked", lockDisabled)).toBe(false);
    expect(shouldLockOnIdleState("idle", lockDisabled)).toBe(false);
  });
});
