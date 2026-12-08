import { describe, expect, it, vi } from "vitest";
import { BackendManager } from "../src/core/backend/manager";
import {
  base64UrlDecode,
  base64UrlEncode,
  generatePairingCode,
  getNativeHostName,
  NATIVE_BRIDGE_CAPABILITIES,
  NATIVE_BRIDGE_GRANT_KEY,
  NATIVE_HOST_DEV,
  NATIVE_HOST_PROD,
  NativeBridgeBackend,
  NativeBridgeError,
  type NativePort,
} from "../src/core/backend/native-bridge";
import { StandaloneBackend } from "../src/core/backend/standalone";
import { DeviceType } from "../src/core/api/client";
import { utf8Encode } from "../src/core/crypto/bytes";
import { PendingSaveStore } from "../src/core/messaging/pending-save";
import { createMessageRouter } from "../src/core/messaging/protocol";
import {
  AUTO_LOCK_ALARM_NAME,
  SessionStore,
  SettingsStore,
  type AlarmScheduler,
} from "../src/core/session/session";
import { SnapshotStore, type KeyValueStorage } from "../src/core/storage/snapshot";

function createMemoryStorage() {
  const data = new Map<string, unknown>();
  const storage: KeyValueStorage = {
    async get(keys) {
      if (keys === undefined) {
        return Object.fromEntries(data.entries());
      }
      const list = Array.isArray(keys) ? keys : [keys];
      const result: Record<string, unknown> = {};
      for (const key of list) {
        if (data.has(key)) {
          result[key] = structuredClone(data.get(key));
        }
      }
      return result;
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
  };
  return { data, storage };
}

async function computeExpectedProof(
  tokenBase64Url: string,
  role: "server" | "client",
  clientId: string,
  clientNonce: string,
  serverNonce: string,
): Promise<string> {
  const tokenBytes = base64UrlDecode(tokenBase64Url);
  const digest = await crypto.subtle.digest("SHA-256", tokenBytes);
  const key = await crypto.subtle.importKey(
    "raw",
    digest,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    utf8Encode(`govault-bridge-v1-${role}|${clientId}|${clientNonce}|${serverNonce}`),
  );
  return base64UrlEncode(new Uint8Array(sig));
}

interface FakeDesktopOptions {
  state?: "locked" | "unlocked" | "signed_out" | "account_changed";
  accountLabel?: string;
  unlockMethods?: string[];
  forgeServerProof?: boolean;
  rejectAuth?: boolean;
  pairError?: string;
  onUnlock?: () => void;
}

function createFakeDesktop(options: FakeDesktopOptions = {}) {
  const grants = new Map<string, { token: string }>();
  const sentMessages: Array<{ op: string; args: Record<string, unknown> }> = [];
  const connectedHosts: string[] = [];
  let disconnectCount = 0;

  let currentState = options.state ?? "unlocked";
  const accountLabel = options.accountLabel ?? "alice@example.com";
  const unlockMethods = options.unlockMethods ?? ["touch_id", "master_password"];

  const connectNative = (hostName: string): NativePort => {
    connectedHosts.push(hostName);
    const messageListeners = new Set<(message: unknown) => void>();
    const disconnectListeners = new Set<() => void>();
    let closed = false;
    let authenticatedClientId = "";
    let pendingChallenge: {
      clientId: string;
      clientNonce: string;
      serverNonce: string;
    } | null = null;

    const reply = (id: string, payload: { result?: unknown; error?: { code: string } }) => {
      queueMicrotask(() => {
        if (closed) {
          return;
        }
        const envelope = { v: 1, id, ...payload };
        for (const listener of messageListeners) {
          listener(envelope);
        }
      });
    };

    const port: NativePort = {
      postMessage(raw: unknown) {
        if (closed) {
          throw new Error("Port is disconnected.");
        }
        const req = raw as {
          v: number;
          id: string;
          op: string;
          args: Record<string, unknown>;
        };
        sentMessages.push({ op: req.op, args: req.args });

        void (async () => {
          if (req.v !== 1) {
            reply(req.id, { error: { code: "unsupported_version" } });
            return;
          }

          if (req.op === "pair") {
            if (authenticatedClientId) {
              reply(req.id, { error: { code: "bad_request" } });
              return;
            }
            if (options.pairError) {
              reply(req.id, { error: { code: options.pairError } });
              return;
            }
            const tokenBytes = new Uint8Array(32);
            crypto.getRandomValues(tokenBytes);
            const token = base64UrlEncode(tokenBytes);
            const clientId = "client-grant-1";
            grants.set(clientId, { token });
            reply(req.id, { result: { clientId, token } });
            return;
          }

          if (req.op === "auth") {
            const clientId = String(req.args.clientId ?? "");
            const clientNonce = typeof req.args.clientNonce === "string" ? req.args.clientNonce : "";
            const clientProof = typeof req.args.clientProof === "string" ? req.args.clientProof : "";

            if (options.rejectAuth) {
              reply(req.id, { error: { code: "unauthorized" } });
              return;
            }

            const grant = grants.get(clientId);
            if (!grant) {
              reply(req.id, { error: { code: "unauthorized" } });
              return;
            }

            if (clientNonce && !clientProof) {
              const serverNonceBytes = new Uint8Array(32);
              crypto.getRandomValues(serverNonceBytes);
              const serverNonce = base64UrlEncode(serverNonceBytes);
              pendingChallenge = { clientId, clientNonce, serverNonce };

              let serverProof = await computeExpectedProof(
                grant.token,
                "server",
                clientId,
                clientNonce,
                serverNonce,
              );
              if (options.forgeServerProof) {
                const tampered = base64UrlDecode(serverProof);
                tampered[0] = tampered[0]! ^ 0xff;
                serverProof = base64UrlEncode(tampered);
              }
              reply(req.id, { result: { serverNonce, serverProof } });
              return;
            }

            if (pendingChallenge && pendingChallenge.clientId === clientId && clientProof) {
              const expectedClientProof = await computeExpectedProof(
                grant.token,
                "client",
                clientId,
                pendingChallenge.clientNonce,
                pendingChallenge.serverNonce,
              );
              pendingChallenge = null;
              if (clientProof === expectedClientProof) {
                authenticatedClientId = clientId;
                reply(req.id, { result: {} });
                return;
              }
            }

            pendingChallenge = null;
            reply(req.id, { error: { code: "unauthorized" } });
            return;
          }

          if (!authenticatedClientId) {
            reply(req.id, { error: { code: "unauthorized" } });
            return;
          }

          switch (req.op) {
            case "status":
              reply(req.id, {
                result: {
                  state: currentState,
                  label: accountLabel,
                  unlockMethods: currentState === "account_changed" ? [] : unlockMethods,
                },
              });
              return;

            case "unlock":
              if (currentState !== "locked") {
                reply(req.id, { error: { code: "unavailable" } });
                return;
              }
              options.onUnlock?.();
              currentState = "unlocked";
              reply(req.id, { result: {} });
              return;

            case "list_matches":
              if (currentState !== "unlocked") {
                reply(req.id, { error: { code: "unavailable" } });
                return;
              }
              reply(req.id, {
                result: {
                  matches: [
                    {
                      id: "item-1",
                      revision: "2026-01-02T03:04:05Z",
                      name: "GitHub",
                      username: "alice",
                      hasTotp: true,
                      reprompt: false,
                    },
                  ],
                },
              });
              return;

            case "get_secret":
              if (
                currentState !== "unlocked" ||
                req.args.id !== "item-1" ||
                req.args.revision !== "2026-01-02T03:04:05Z" ||
                req.args.url !== "https://github.com/login"
              ) {
                reply(req.id, { error: { code: "unavailable" } });
                return;
              }
              reply(req.id, {
                result: {
                  username: "alice",
                  password: "desktop-secret-password",
                },
              });
              return;

            case "get_totp":
              if (currentState !== "unlocked" || req.args.id !== "item-1") {
                reply(req.id, { error: { code: "unavailable" } });
                return;
              }
              reply(req.id, {
                result: {
                  code: "042385",
                  expiresAt: 1767323100,
                },
              });
              return;

            default:
              reply(req.id, { error: { code: "unknown_op" } });
          }
        })();
      },
      disconnect() {
        if (!closed) {
          closed = true;
          disconnectCount++;
          for (const listener of disconnectListeners) {
            listener();
          }
        }
      },
      onMessage: {
        addListener(listener) {
          messageListeners.add(listener);
        },
        removeListener(listener) {
          messageListeners.delete(listener);
        },
      },
      onDisconnect: {
        addListener(listener) {
          disconnectListeners.add(listener);
        },
        removeListener(listener) {
          disconnectListeners.delete(listener);
        },
      },
    };
    return port;
  };

  return {
    connectNative,
    grants,
    sentMessages,
    connectedHosts,
    getDisconnectCount: () => disconnectCount,
    setState(next: "locked" | "unlocked" | "signed_out" | "account_changed") {
      currentState = next;
    },
  };
}

describe("NativeBridgeBackend protocol and security", () => {
  it("selects production and development native host names", () => {
    expect(getNativeHostName(false)).toBe(NATIVE_HOST_PROD);
    expect(getNativeHostName(true)).toBe(NATIVE_HOST_DEV);
  });

  it("pairs with 6-digit comparison code, persists grant, authenticates via mutual HMAC-SHA256, and runs vault ops", async () => {
    const { data, storage } = createMemoryStorage();
    const desktop = createFakeDesktop({ state: "locked" });
    const bridge = new NativeBridgeBackend({
      connectNative: desktop.connectNative,
      localStorage: storage,
      hostName: NATIVE_HOST_DEV,
      defaultLabel: "Firefox on Mac",
      idleTimeoutMs: 0,
    });

    const initial = await bridge.getStatus();
    expect(initial.state).toBe("signed_out");
    expect(initial.capabilities).toEqual(NATIVE_BRIDGE_CAPABILITIES);
    expect(desktop.connectedHosts).toHaveLength(0);

    const code = generatePairingCode();
    expect(code).toMatch(/^[0-9]{6}$/);
    const pairedStatus = await bridge.pair({ code });
    expect(desktop.connectedHosts).toEqual([NATIVE_HOST_DEV]);
    expect(data.has(NATIVE_BRIDGE_GRANT_KEY)).toBe(true);
    expect(pairedStatus.mode).toBe("native-bridge");
    expect(pairedStatus.state).toBe("locked");
    expect(pairedStatus.accountLabel).toBe("alice@example.com");
    expect(pairedStatus.unlockMethods).toEqual(["touch_id", "master_password"]);

    const unlockedStatus = await bridge.requestUnlock();
    expect(unlockedStatus.state).toBe("unlocked");

    const matches = await bridge.listMatches("https://github.com/login");
    expect(matches).toHaveLength(1);
    expect(matches[0]).toMatchObject({
      id: "item-1",
      name: "GitHub",
      username: "alice",
      hasTotp: true,
    });

    const secret = await bridge.getLoginSecret({
      url: "https://github.com/login",
      id: "item-1",
      revision: "2026-01-02T03:04:05Z",
    });
    expect(secret).toEqual({ username: "alice", password: "desktop-secret-password" });

    const totp = await bridge.getTotp({
      url: "https://github.com/login",
      id: "item-1",
      revision: "2026-01-02T03:04:05Z",
    });
    expect(totp).toEqual({ code: "042385", expiresAt: 1767323100 });

    const unpaired = await bridge.unpair();
    expect(unpaired.state).toBe("signed_out");
    expect(data.has(NATIVE_BRIDGE_GRANT_KEY)).toBe(false);
    expect(desktop.getDisconnectCount()).toBeGreaterThanOrEqual(1);
  });

  it("rejects forged server MAC in constant time and disconnects without sending clientProof", async () => {
    const { storage } = createMemoryStorage();
    const tokenBytes = new Uint8Array(32);
    crypto.getRandomValues(tokenBytes);
    const token = base64UrlEncode(tokenBytes);

    const desktop = createFakeDesktop({ forgeServerProof: true });
    desktop.grants.set("client-1", { token });
    await storage.set({
      [NATIVE_BRIDGE_GRANT_KEY]: {
        clientId: "client-1",
        token,
        label: "Chrome",
        pairedAt: new Date().toISOString(),
      },
    });

    const bridge = new NativeBridgeBackend({
      connectNative: desktop.connectNative,
      localStorage: storage,
      idleTimeoutMs: 0,
    });

    await expect(bridge.listMatches("https://github.com/login")).rejects.toMatchObject({
      name: "NativeBridgeError",
      code: "AUTH_FAILED",
    });

    const authRequests = desktop.sentMessages.filter((msg) => msg.op === "auth");
    expect(authRequests).toHaveLength(1);
    expect(authRequests[0]?.args.clientNonce).toBeTruthy();
    expect(authRequests[0]?.args.clientProof).toBeUndefined();
    expect(desktop.getDisconnectCount()).toBe(1);

    const status = await bridge.getStatus();
    expect(status.state).toBe("disconnected");
  });

  it("handles account_changed, disconnected host, and revoked grant cleanly", async () => {
    const { data, storage } = createMemoryStorage();

    const disconnectedBridge = new NativeBridgeBackend({
      connectNative: () => {
        throw new Error("Native host not found");
      },
      localStorage: storage,
      idleTimeoutMs: 0,
    });

    const tokenBytes = new Uint8Array(32);
    crypto.getRandomValues(tokenBytes);
    const token = base64UrlEncode(tokenBytes);
    await storage.set({
      [NATIVE_BRIDGE_GRANT_KEY]: {
        clientId: "client-1",
        token,
        label: "Chrome",
        pairedAt: new Date().toISOString(),
      },
    });

    expect((await disconnectedBridge.getStatus()).state).toBe("disconnected");

    const desktop = createFakeDesktop({ state: "account_changed" });
    desktop.grants.set("client-1", { token });
    const bridge = new NativeBridgeBackend({
      connectNative: desktop.connectNative,
      localStorage: storage,
      idleTimeoutMs: 0,
    });

    const changedStatus = await bridge.getStatus();
    expect(changedStatus.state).toBe("account_changed");
    expect(changedStatus.unlockMethods).toEqual([]);

    const revokedDesktop = createFakeDesktop({ rejectAuth: true });
    const revokedBridge = new NativeBridgeBackend({
      connectNative: revokedDesktop.connectNative,
      localStorage: storage,
      idleTimeoutMs: 0,
    });

    const revokedStatus = await revokedBridge.getStatus();
    expect(revokedStatus.state).toBe("signed_out");
    expect(data.has(NATIVE_BRIDGE_GRANT_KEY)).toBe(false);
  });

  it("returns empty matches for non-HTTP(S) or invalid URLs without opening a native port", async () => {
    const { storage } = createMemoryStorage();
    const connectNative = vi.fn(() => {
      throw new Error("connectNative should not be called");
    });

    const bridge = new NativeBridgeBackend({
      connectNative,
      localStorage: storage,
      idleTimeoutMs: 0,
    });

    expect(await bridge.listMatches("chrome://newtab/")).toEqual([]);
    expect(await bridge.listMatches("about:blank")).toEqual([]);
    expect(await bridge.listMatches("https://user:pass@example.com/login")).toEqual([]);
    expect(await bridge.listMatches("https://example.com\\login")).toEqual([]);
    expect(connectNative).not.toHaveBeenCalled();
  });

  it("strips all control and format characters from client labels and validates 6-digit pairing codes", async () => {
    const { storage } = createMemoryStorage();
    const desktop = createFakeDesktop();
    const bridge = new NativeBridgeBackend({
      connectNative: desktop.connectNative,
      localStorage: storage,
      idleTimeoutMs: 0,
    });

    expect(generatePairingCode()).toMatch(/^[0-9]{6}$/);
    await expect(bridge.pair({ code: "abc" })).rejects.toBeInstanceOf(NativeBridgeError);

    await bridge.pair({ code: "123456", label: "Fire\u0000fox\u200B on \u0007Mac" });
    const pairReq = desktop.sentMessages.find((msg) => msg.op === "pair");
    expect(pairReq?.args.label).toBe("Firefox on Mac");
  });
});

describe("BackendManager dual-mode switching and router security", () => {
  it("locks Standalone session on switch to Native Bridge, disconnects bridge on switch back, and blocks bridge/* from content scripts", async () => {
    const localMem = createMemoryStorage();
    const sessionMem = createMemoryStorage();
    const clearedAlarms: string[] = [];
    const alarms: AlarmScheduler = {
      create() {},
      clear(name) {
        clearedAlarms.push(name);
        return Promise.resolve(true);
      },
    };

    const snapshotStore = new SnapshotStore(localMem.storage);
    const sessionStore = new SessionStore(sessionMem.storage);
    const settingsStore = new SettingsStore(localMem.storage);
    const pendingSaves = new PendingSaveStore();
    pendingSaves.set(1, {
      mode: "create",
      url: "https://github.com/login",
      host: "github.com",
      username: "alice",
      itemName: "github.com",
      password: "pw",
    });

    const standalone = new StandaloneBackend({
      snapshotStore,
      sessionStore,
      settingsStore,
      localStorage: localMem.storage,
      deviceType: DeviceType.ChromeExtension,
      alarms,
      onLock: () => pendingSaves.clearAll(),
    });
    const lockSpy = vi.spyOn(standalone, "lock");

    const desktop = createFakeDesktop({ state: "unlocked" });
    const nativeBridge = new NativeBridgeBackend({
      connectNative: desktop.connectNative,
      localStorage: localMem.storage,
      idleTimeoutMs: 0,
    });

    const backendManager = new BackendManager({
      standalone,
      nativeBridge,
      settingsStore,
    });

    const router = createMessageRouter({
      runtimeId: "ext-id",
      extensionUrlPrefix: "chrome-extension://ext-id/",
      backendManager,
      pendingSaves,
    });

    const contentSender = {
      id: "ext-id",
      url: "https://github.com/login",
      tab: { id: 1, url: "https://github.com/login" },
      frameId: 0,
    };
    const popupSender = { id: "ext-id" };

    // Content scripts cannot call bridge/* or privileged vault/get-secret routes
    for (const msg of [
      { type: "bridge/pair" },
      { type: "bridge/unpair" },
      { type: "bridge/set-mode", mode: "native-bridge" },
      {
        type: "vault/get-secret",
        selection: {
          url: "https://github.com/login",
          id: "item-1",
          revision: "2026-01-02T03:04:05Z",
        },
      },
    ]) {
      const res = await router(msg, contentSender);
      expect(res).toEqual({
        ok: false,
        error: { code: "FORBIDDEN", message: expect.any(String) },
      });
    }

    // Switch to native-bridge locks standalone and clears pending saves + auto-lock alarm
    const switchRes = await router(
      { type: "bridge/set-mode", mode: "native-bridge" },
      popupSender,
    );
    expect(switchRes.ok).toBe(true);
    expect(lockSpy).toHaveBeenCalledTimes(1);
    expect(clearedAlarms).toContain(AUTO_LOCK_ALARM_NAME);
    expect(pendingSaves.has(1)).toBe(false);

    // Pair and verify content-script list-matches + fill-item route to Native Bridge
    const pairRes = await router({ type: "bridge/pair", code: "123456" }, popupSender);
    expect(pairRes.ok).toBe(true);
    if (pairRes.ok) {
      expect((pairRes.data as { state: string }).state).toBe("unlocked");
    }

    const matchesRes = await router({ type: "content/list-matches" }, contentSender);
    expect(matchesRes.ok).toBe(true);
    if (matchesRes.ok) {
      expect(matchesRes.data).toHaveLength(1);
    }

    const fillRes = await router(
      { type: "content/fill-item", id: "item-1", revision: "2026-01-02T03:04:05Z" },
      contentSender,
    );
    expect(fillRes).toEqual({
      ok: true,
      data: { username: "alice", password: "desktop-secret-password" },
    });

    // content/capture-login silently returns { prompt: null } in Native Bridge mode
    const captureRes = await router(
      { type: "content/capture-login", username: "alice", password: "new-password" },
      contentSender,
    );
    expect(captureRes).toEqual({ ok: true, data: { prompt: null } });

    // Switch back to standalone disconnects the native port
    const disconnectsBefore = desktop.getDisconnectCount();
    const backRes = await router(
      { type: "bridge/set-mode", mode: "standalone" },
      popupSender,
    );
    expect(backRes.ok).toBe(true);
    expect(desktop.getDisconnectCount()).toBeGreaterThan(disconnectsBefore);
  });
});
