import { describe, expect, it, vi } from "vitest";
import { DeviceType, type FetchLike, type RawSyncPayload } from "../src/core/api/client";
import { BackendError, StandaloneBackend } from "../src/core/backend/standalone";
import { CipherType, encryptCipher, type CipherRecord } from "../src/core/crypto/cipher";
import { deriveMasterKey, KdfType, type KdfConfig } from "../src/core/crypto/kdf";
import {
  encryptBytes,
  formatEncString,
  generateSymmetricKey,
  stretchMasterKey,
  symmetricKeyToBytes,
} from "../src/core/crypto/symmetric";
import { createMessageRouter } from "../src/core/messaging/protocol";
import {
  SessionStore,
  SettingsStore,
  type AlarmScheduler,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { SnapshotStore, type KeyValueStorage } from "../src/core/storage/snapshot";

const TEST_EMAIL = "alice@example.com";
const TEST_PASSWORD = "correct-horse-battery-staple";
const TEST_KDF: KdfConfig = { type: KdfType.PBKDF2, iterations: 5000 };
const TEST_TOTP_SECRET = "JBSWY3DPEHPK3PXP";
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

async function buildEncryptedFixtures() {
  const masterKey = await deriveMasterKey(TEST_PASSWORD, TEST_EMAIL, TEST_KDF);
  const stretched = await stretchMasterKey(masterKey);
  const userKey = generateSymmetricKey();
  const protectedKey = formatEncString(await encryptBytes(symmetricKeyToBytes(userKey), stretched));

  const plainCiphers: CipherRecord[] = [
    {
      id: "cipher-example",
      type: CipherType.Login,
      revisionDate: "2026-01-01T00:00:00Z",
      name: "Example Login",
      favorite: true,
      login: {
        username: "alice",
        password: "super-secret-password",
        totp: TEST_TOTP_SECRET,
        uris: [{ uri: "https://example.com/login" }],
      },
    },
    {
      id: "cipher-hidden",
      type: CipherType.Login,
      revisionDate: "2026-01-02T00:00:00Z",
      name: "Shared Team Login",
      collectionIds: ["col-hidden"],
      login: {
        username: "team",
        password: "must-not-leak",
        uris: [{ uri: "https://example.com/team" }],
      },
    },
    {
      id: "cipher-other",
      type: CipherType.Login,
      revisionDate: "2026-01-03T00:00:00Z",
      name: "Other Site",
      login: {
        username: "alice-other",
        password: "other-password",
        totp: TEST_TOTP_SECRET,
        uris: [{ uri: "https://other.org" }],
      },
    },
  ];

  const encryptedCiphers = await Promise.all(
    plainCiphers.map((cipher) => encryptCipher(cipher, userKey)),
  );

  const syncPayload: RawSyncPayload = {
    profile: {
      id: "account-1",
      email: TEST_EMAIL,
      premium: false,
      key: protectedKey,
      organizations: [],
    },
    collections: [
      {
        id: "col-hidden",
        organizationId: "org-1",
        name: "Hidden Collection",
        hidePasswords: true,
      },
    ],
    ciphers: encryptedCiphers,
    folders: [],
    policies: [],
    domains: null,
  };

  return { protectedKey, syncPayload };
}

describe("StandaloneBackend", () => {
  it("supports login, restart persistence, origin/revision checks, free TOTP, hidePasswords, 401 refresh, lock, and offline unlock", async () => {
    const { protectedKey, syncPayload } = await buildEncryptedFixtures();
    const localStorage: KeyValueStorage & { data: Map<string, unknown> } = createStorageAdapter();
    const sessionStorage = createStorageAdapter();
    const alarms: AlarmScheduler = {
      create: vi.fn(),
      clear: vi.fn(async () => true),
    };

    let mode: "normal" | "expire-once" | "offline" = "normal";
    let refreshCount = 0;

    const mockFetch: FetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

      if (mode === "offline") {
        throw new TypeError("Failed to fetch");
      }

      if (url.endsWith("/accounts/prelogin")) {
        return jsonResponse({ kdf: TEST_KDF.type, kdfIterations: TEST_KDF.iterations });
      }

      if (url.endsWith("/connect/token")) {
        const body = String(init?.body ?? "");
        if (body.includes("grant_type=refresh_token")) {
          refreshCount++;
          return jsonResponse({
            access_token: `rotated-access-${refreshCount}`,
            refresh_token: `rotated-refresh-${refreshCount}`,
            expires_in: 3600,
            token_type: "Bearer",
          });
        }
        return jsonResponse({
          access_token: "initial-access",
          refresh_token: "initial-refresh",
          expires_in: 3600,
          token_type: "Bearer",
          Key: protectedKey,
        });
      }

      if (url.endsWith("/sync")) {
        const auth = new Headers(init?.headers).get("Authorization");
        if (mode === "expire-once" && auth === "Bearer initial-access") {
          return jsonResponse({ error: "unauthorized" }, 401);
        }
        return jsonResponse(syncPayload);
      }

      return jsonResponse({ error: "not found" }, 404);
    };

    const createBackend = () =>
      new StandaloneBackend({
        snapshotStore: new SnapshotStore(localStorage),
        sessionStore: new SessionStore(sessionStorage),
        settingsStore: new SettingsStore(localStorage),
        localStorage,
        deviceType: DeviceType.ChromeExtension,
        alarms,
        fetch: mockFetch,
        now: () => FIXED_NOW_MS,
        generateDeviceId: () => "device-uuid-1",
      });

    // 1. Login and initial sync.
    const backendA = createBackend();
    expect((await backendA.getStatus()).state).toBe("signed_out");

    const loginRes = await backendA.login({
      server: "us",
      email: TEST_EMAIL,
      masterPassword: TEST_PASSWORD,
    });
    expect(loginRes.status).toBe("authenticated");
    expect((await backendA.getStatus()).state).toBe("unlocked");

    // 2. Simulate Service Worker restart: new StandaloneBackend instance over same storage.
    const backendB = createBackend();
    expect((await backendB.getStatus()).state).toBe("unlocked");

    const matches = await backendB.listMatches("https://sub.example.com/signin");
    expect(matches.map((m) => m.id)).toEqual(["cipher-example", "cipher-hidden"]);

    // 3. Origin and revision enforcement on getLoginSecret & getTotp.
    const secret = await backendB.getLoginSecret({
      url: "https://sub.example.com/signin",
      id: "cipher-example",
      revision: "2026-01-01T00:00:00Z",
    });
    expect(secret).toEqual({ username: "alice", password: "super-secret-password" });

    const tabTotp = await backendB.getTotp({
      url: "https://sub.example.com/signin",
      id: "cipher-example",
      revision: "2026-01-01T00:00:00Z",
    });
    expect(tabTotp.code).toMatch(/^\d{6}$/);

    await expect(
      backendB.getLoginSecret({
        url: "https://evil.com/signin",
        id: "cipher-example",
        revision: "2026-01-01T00:00:00Z",
      }),
    ).rejects.toMatchObject({ code: "ORIGIN_MISMATCH" });

    await expect(
      backendB.getTotp({
        url: "https://sub.example.com/signin",
        id: "cipher-example",
        revision: "stale-revision",
      }),
    ).rejects.toMatchObject({ code: "REVISION_MISMATCH" });

    // 4. getCipherTotp works for free accounts (premium: false) without URL matching.
    const detailTotp = await backendB.getCipherTotp("cipher-other");
    expect(detailTotp.code).toMatch(/^\d{6}$/);

    // 5. hidePasswords enforcement in getCipher and getLoginSecret.
    const hiddenDetail = await backendB.getCipher("cipher-hidden");
    expect(hiddenDetail.username).toBe("team");
    expect(hiddenDetail.password).toBeUndefined();

    await expect(
      backendB.getLoginSecret({
        url: "https://example.com/team",
        id: "cipher-hidden",
        revision: "2026-01-02T00:00:00Z",
      }),
    ).rejects.toMatchObject({ code: "PASSWORD_HIDDEN" });

    // 6. sync() with single-retry 401 refresh persists rotated tokens.
    mode = "expire-once";
    await backendB.sync();
    expect(refreshCount).toBe(1);
    const updatedSnapshot = await new SnapshotStore(localStorage).load();
    expect(updatedSnapshot?.refreshToken).toBe("rotated-refresh-1");
    const updatedSession = await new SessionStore(sessionStorage).load();
    expect(updatedSession?.accessToken).toBe("rotated-access-1");

    // 7. lock() clears session keys; offline unlock succeeds from SnapshotStore.
    await backendB.lock();
    expect(sessionStorage.data.size).toBe(0);
    expect((await backendB.getStatus()).state).toBe("locked");
    await expect(backendB.listMatches("https://example.com")).rejects.toBeInstanceOf(BackendError);

    mode = "offline";
    const unlockedStatus = await backendB.requestUnlock({ masterPassword: TEST_PASSWORD });
    expect(unlockedStatus.state).toBe("unlocked");
    const offlineMatches = await backendB.listMatches("https://example.com");
    expect(offlineMatches).toHaveLength(2);

    // 8. logout() clears snapshot and session.
    await backendB.logout();
    expect((await backendB.getStatus()).state).toBe("signed_out");
    expect(localStorage.data.has("govault.vaultSnapshot.v1")).toBe(false);
  });

  it("reuses one persistent deviceIdentifier across login, email 2FA, and new-device OTP", async () => {
    const localStorage = createStorageAdapter();
    const sessionStorage = createStorageAdapter();
    const seenDeviceIds: string[] = [];
    let generated = 0;

    const mockFetch: FetchLike = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/accounts/prelogin")) {
        return jsonResponse({ kdf: TEST_KDF.type, kdfIterations: TEST_KDF.iterations });
      }
      if (url.endsWith("/two-factor/send-email-login")) {
        const body = JSON.parse(String(init?.body)) as { deviceIdentifier: string };
        seenDeviceIds.push(body.deviceIdentifier);
        return jsonResponse({});
      }
      if (url.endsWith("/accounts/resend-new-device-otp")) {
        seenDeviceIds.push(new Headers(init?.headers).get("Device-Identifier") ?? "");
        return jsonResponse({});
      }
      if (url.endsWith("/connect/token")) {
        const params = new URLSearchParams(String(init?.body));
        seenDeviceIds.push(params.get("deviceIdentifier") ?? "");
        return jsonResponse({
          error: "device_error",
          errorModel: { message: "new device verification required" },
        }, 400);
      }
      return jsonResponse({}, 404);
    };

    const makeBackend = () =>
      new StandaloneBackend({
        snapshotStore: new SnapshotStore(localStorage),
        sessionStore: new SessionStore(sessionStorage),
        settingsStore: new SettingsStore(localStorage),
        localStorage,
        deviceType: DeviceType.ChromeExtension,
        fetch: mockFetch,
        generateDeviceId: () => `device-${++generated}`,
      });

    const backend1 = makeBackend();
    await backend1.login({ server: "us", email: TEST_EMAIL, masterPassword: TEST_PASSWORD });
    await backend1.sendEmailTwoFactor({ server: "us", email: TEST_EMAIL, masterPassword: TEST_PASSWORD });

    // Even after restart before login completes, the same persisted deviceIdentifier is reused.
    const backend2 = makeBackend();
    await backend2.resendNewDeviceOtp({ server: "us", email: TEST_EMAIL, masterPassword: TEST_PASSWORD });

    expect(generated).toBe(1);
    expect(seenDeviceIds).toEqual(["device-1", "device-1", "device-1"]);
  });

  it("aborts in-flight sync without re-persisting session or snapshot when locked concurrently", async () => {
    const { protectedKey, syncPayload } = await buildEncryptedFixtures();
    const localStorage = createStorageAdapter();
    const sessionStorage = createStorageAdapter();

    let releaseSync!: () => void;
    let blockNextSync = false;

    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url.endsWith("/accounts/prelogin")) {
        return jsonResponse({ kdf: TEST_KDF.type, kdfIterations: TEST_KDF.iterations });
      }
      if (url.endsWith("/connect/token")) {
        return jsonResponse({
          access_token: "access-1",
          refresh_token: "refresh-1",
          expires_in: 3600,
          token_type: "Bearer",
          Key: protectedKey,
        });
      }
      if (url.endsWith("/sync")) {
        if (blockNextSync) {
          await new Promise<void>((resolve) => {
            releaseSync = resolve;
          });
        }
        return jsonResponse(syncPayload);
      }
      return jsonResponse({}, 404);
    };

    const backend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(localStorage),
      sessionStore: new SessionStore(sessionStorage),
      settingsStore: new SettingsStore(localStorage),
      localStorage,
      deviceType: DeviceType.ChromeExtension,
      fetch: mockFetch,
    });

    await backend.login({ server: "us", email: TEST_EMAIL, masterPassword: TEST_PASSWORD });
    blockNextSync = true;

    const syncPromise = backend.sync();
    await new Promise((resolve) => setTimeout(resolve, 10));
    await backend.logout();
    releaseSync();

    await expect(syncPromise).rejects.toMatchObject({ code: "LOCKED" });
    expect(sessionStorage.data.size).toBe(0);
    expect(localStorage.data.has("govault.vaultSnapshot.v1")).toBe(false);
  });
});

describe("Message router trust boundary", () => {
  it("rejects untrusted senders, blocks privileged calls from content scripts, and ignores spoofed URLs", async () => {
    const { protectedKey, syncPayload } = await buildEncryptedFixtures();
    const localStorage = createStorageAdapter();
    const sessionStorage = createStorageAdapter();

    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url.endsWith("/accounts/prelogin")) {
        return jsonResponse({ kdf: TEST_KDF.type, kdfIterations: TEST_KDF.iterations });
      }
      if (url.endsWith("/connect/token")) {
        return jsonResponse({
          access_token: "access-1",
          refresh_token: "refresh-1",
          expires_in: 3600,
          token_type: "Bearer",
          Key: protectedKey,
        });
      }
      if (url.endsWith("/sync")) {
        return jsonResponse(syncPayload);
      }
      return jsonResponse({}, 404);
    };

    const backend = new StandaloneBackend({
      snapshotStore: new SnapshotStore(localStorage),
      sessionStore: new SessionStore(sessionStorage),
      settingsStore: new SettingsStore(localStorage),
      deviceType: DeviceType.ChromeExtension,
      fetch: mockFetch,
    });

    await backend.login({
      server: "us",
      email: TEST_EMAIL,
      masterPassword: TEST_PASSWORD,
    });

    const sendMessageSpy = vi.fn(async () => ({}));
    const clipboardCopySpy = vi.fn(async (_text: string) => {});
    const router = createMessageRouter({
      runtimeId: "ext-runtime-id",
      extensionUrlPrefix: "chrome-extension://ext-runtime-id/",
      backend,
      tabs: {
        get: async () => ({ id: 10, url: "https://example.com/login" }),
        sendMessage: sendMessageSpy,
      },
      onClipboardCopy: clipboardCopySpy,
    });

    // Wrong runtime ID rejected.
    const foreign = await router({ type: "vault/status" }, { id: "other-extension" });
    expect(foreign).toEqual({
      ok: false,
      error: { code: "FORBIDDEN", message: "Untrusted message sender." },
    });

    // Privileged vault/* and settings/* calls rejected from content scripts (sender.tab present).
    const fromContentVault = await router(
      { type: "vault/search", query: "example" },
      { id: "ext-runtime-id", url: "https://example.com", tab: { id: 1, url: "https://example.com" } },
    );
    expect(fromContentVault.ok).toBe(false);
    if (!fromContentVault.ok) {
      expect(fromContentVault.error.code).toBe("FORBIDDEN");
    }

    const fromContentSettings = await router(
      { type: "settings/get" },
      { id: "ext-runtime-id", url: "https://example.com", tab: { id: 1, url: "https://example.com" } },
    );
    expect(fromContentSettings.ok).toBe(false);
    if (!fromContentSettings.ok) {
      expect(fromContentSettings.error.code).toBe("FORBIDDEN");
    }

    // Privileged popup call (no sender.tab) and options page tab (extension URL prefix) succeed.
    const fromPopup = await router({ type: "vault/status" }, { id: "ext-runtime-id" });
    expect(fromPopup.ok).toBe(true);

    const fromOptionsTab = await router(
      { type: "settings/get" },
      {
        id: "ext-runtime-id",
        url: "chrome-extension://ext-runtime-id/options.html",
        tab: { id: 9, url: "chrome-extension://ext-runtime-id/options.html" },
      },
    );
    expect(fromOptionsTab.ok).toBe(true);

    // vault/fill-tab targets only frameId 0 and rejects non-zero frameId.
    const fillTopFrame = await router(
      { type: "vault/fill-tab", tabId: 10, id: "cipher-example", revision: "2026-01-01T00:00:00Z" },
      { id: "ext-runtime-id" },
    );
    expect(fillTopFrame).toEqual({ ok: true, data: { filled: true } });
    expect(sendMessageSpy).toHaveBeenCalledWith(
      10,
      { type: "content/apply-fill", username: "alice", password: "super-secret-password" },
      { frameId: 0 },
    );

    const fillSubframe = await router(
      {
        type: "vault/fill-tab",
        tabId: 10,
        id: "cipher-example",
        revision: "2026-01-01T00:00:00Z",
        frameId: 2,
      },
      { id: "ext-runtime-id" },
    );
    expect(fillSubframe.ok).toBe(false);
    if (!fillSubframe.ok) {
      expect(fillSubframe.error.code).toBe("FORBIDDEN");
    }

    // Subframe content script calls are rejected with FORBIDDEN.
    const subframeList = await router(
      { type: "content/list-matches" },
      { id: "ext-runtime-id", frameId: 2, tab: { id: 10, url: "https://example.com/login" } },
    );
    expect(subframeList.ok).toBe(false);
    if (!subframeList.ok) {
      expect(subframeList.error.code).toBe("FORBIDDEN");
    }

    const subframeFill = await router(
      {
        type: "content/fill-item",
        id: "cipher-example",
        revision: "2026-01-01T00:00:00Z",
      },
      {
        id: "ext-runtime-id",
        frameId: 2,
        url: "https://example.com/login",
        tab: { id: 10, url: "https://example.com/login" },
      },
    );
    expect(subframeFill.ok).toBe(false);
    if (!subframeFill.ok) {
      expect(subframeFill.error.code).toBe("FORBIDDEN");
    }

    // Disabling inline autofill suppresses content/list-matches.
    await backend.updateSettings({ inlineAutofillEnabled: false });
    const disabledList = await router(
      { type: "content/list-matches" },
      {
        id: "ext-runtime-id",
        frameId: 0,
        url: "https://example.com/login",
        tab: { id: 10, url: "https://example.com/login" },
      },
    );
    expect(disabledList.ok).toBe(false);
    if (!disabledList.ok) {
      expect(disabledList.error.code).toBe("INLINE_DISABLED");
    }
    await backend.updateSettings({ inlineAutofillEnabled: true });

    // Content script cannot spoof URL in payload for list-matches or fill-item.
    const spoofedList = await router(
      { type: "content/list-matches", url: "https://example.com/login" },
      { id: "ext-runtime-id", url: "https://evil.com/phish", tab: { id: 2, url: "https://evil.com/phish" } },
    );
    expect(spoofedList).toEqual({ ok: true, data: [] });

    const spoofedFill = await router(
      {
        type: "content/fill-item",
        url: "https://example.com/login",
        id: "cipher-example",
        revision: "2026-01-01T00:00:00Z",
      },
      { id: "ext-runtime-id", url: "https://evil.com/phish", tab: { id: 2, url: "https://evil.com/phish" } },
    );
    expect(spoofedFill.ok).toBe(false);
    if (!spoofedFill.ok) {
      expect(spoofedFill.error.code).toBe("ORIGIN_MISMATCH");
    }

    // Legitimate content script on example.com succeeds and triggers TOTP auto-copy without returning TOTP.
    await backend.updateSettings({ copyTotpOnAutofill: true });
    const legitFill = await router(
      {
        type: "content/fill-item",
        id: "cipher-example",
        revision: "2026-01-01T00:00:00Z",
      },
      { id: "ext-runtime-id", frameId: 0, tab: { id: 3, url: "https://example.com/login" } },
    );
    expect(legitFill).toEqual({
      ok: true,
      data: { username: "alice", password: "super-secret-password" },
    });
    expect(clipboardCopySpy).toHaveBeenCalledTimes(1);
    expect(clipboardCopySpy.mock.calls[0]?.[0]).toMatch(/^\d{6}$/);

    // Clipboard failure during optional TOTP auto-copy never aborts returning login credentials.
    clipboardCopySpy.mockRejectedValueOnce(new Error("Clipboard unavailable"));
    const fillDespiteClipboardError = await router(
      {
        type: "content/fill-item",
        id: "cipher-example",
        revision: "2026-01-01T00:00:00Z",
      },
      { id: "ext-runtime-id", frameId: 0, tab: { id: 3, url: "https://example.com/login" } },
    );
    expect(fillDespiteClipboardError).toEqual({
      ok: true,
      data: { username: "alice", password: "super-secret-password" },
    });

    // Hidden password collections and stale revisions remain blocked on content/fill-item.
    const hiddenFill = await router(
      {
        type: "content/fill-item",
        id: "cipher-hidden",
        revision: "2026-01-02T00:00:00Z",
      },
      { id: "ext-runtime-id", frameId: 0, url: "https://example.com/team", tab: { id: 3, url: "https://example.com/team" } },
    );
    expect(hiddenFill.ok).toBe(false);
    if (!hiddenFill.ok) {
      expect(hiddenFill.error.code).toBe("PASSWORD_HIDDEN");
    }
  });
});
