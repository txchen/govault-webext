import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createSavePromptController, type SavePromptTransport } from "../src/autofill/save-prompt";
import { DeviceType, type FetchLike, type RawSyncPayload } from "../src/core/api/client";
import { resolveEndpoints } from "../src/core/api/endpoints";
import { StandaloneBackend } from "../src/core/backend/standalone";
import { CipherType, encryptCipher, type CipherRecord } from "../src/core/crypto/cipher";
import { KdfType, type KdfConfig } from "../src/core/crypto/kdf";
import { generateSymmetricKey, type SymmetricKey } from "../src/core/crypto/symmetric";
import {
  PENDING_SAVE_TTL_MS,
  PendingSaveStore,
  type SavePromptMetadata,
} from "../src/core/messaging/pending-save";
import { createMessageRouter, type MessageSender } from "../src/core/messaging/protocol";
import {
  SessionStore,
  SettingsStore,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { SnapshotStore, type KeyValueStorage } from "../src/core/storage/snapshot";

const RUNTIME_ID = "govault-ext-test";
const TEST_EMAIL = "alice@example.com";
const TEST_ACCOUNT_ID = "account-1";
const TEST_KDF: KdfConfig = { type: KdfType.PBKDF2, iterations: 5000 };

function createMemoryStorage(): SessionStorageAdapter & { data: Map<string, unknown> } {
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

async function makeEncryptedLogin(
  userKey: SymmetricKey,
  fields: {
    id: string;
    name: string;
    username: string;
    password: string;
    uri: string;
    collectionIds?: string[];
    reprompt?: number;
  },
): Promise<CipherRecord> {
  return encryptCipher(
    {
      id: fields.id,
      type: CipherType.Login,
      name: fields.name,
      folderId: null,
      organizationId: null,
      favorite: false,
      reprompt: fields.reprompt ?? 0,
      revisionDate: "2026-01-01T00:00:00.000Z",
      collectionIds: fields.collectionIds,
      login: {
        username: fields.username,
        password: fields.password,
        uris: [{ uri: fields.uri, match: null }],
      },
    },
    userKey,
  );
}

async function setupRouterEnv(options?: {
  userKey?: SymmetricKey;
  ciphers?: CipherRecord[];
  collections?: RawSyncPayload["collections"];
  unlocked?: boolean;
  savePromptEnabled?: boolean;
  now?: () => number;
}) {
  const localStorage: KeyValueStorage & { data: Map<string, unknown> } = createMemoryStorage();
  const sessionStorage = createMemoryStorage();
  const snapshotStore = new SnapshotStore(localStorage);
  const sessionStore = new SessionStore(sessionStorage);
  const settingsStore = new SettingsStore(localStorage);
  const userKey = options?.userKey ?? generateSymmetricKey();

  if (options?.savePromptEnabled !== undefined) {
    await settingsStore.update({ savePromptEnabled: options.savePromptEnabled });
  }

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
      ciphers: options?.ciphers ?? [],
      collections: options?.collections ?? [],
    },
  });

  if (options?.unlocked !== false) {
    await sessionStore.save({
      accountKey: `https://vault.example.com#${TEST_ACCOUNT_ID}`,
      accountId: TEST_ACCOUNT_ID,
      userKey,
      orgKeys: new Map(),
      accessToken: "access-1",
    });
  }

  const createdPayloads: unknown[] = [];
  const updatedPayloads: Array<{ id: string; body: unknown }> = [];

  const fetchMock: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = (init?.method ?? "GET").toUpperCase();
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;

    if (method === "POST" && url.endsWith("/api/ciphers")) {
      createdPayloads.push(body);
      return jsonResponse({
        ...body,
        id: "created-cipher-1",
        revisionDate: "2026-02-01T00:00:00.000Z",
      });
    }

    if (method === "PUT" && url.includes("/api/ciphers/")) {
      const id = url.split("/api/ciphers/")[1]!;
      updatedPayloads.push({ id, body });
      return jsonResponse({
        ...body,
        id,
        revisionDate: "2026-02-02T00:00:00.000Z",
      });
    }

    return jsonResponse({ error: "unexpected" }, 500);
  };

  const pendingSaves = new PendingSaveStore({ now: options?.now });
  const backend = new StandaloneBackend({
    snapshotStore,
    sessionStore,
    settingsStore,
    localStorage,
    deviceType: DeviceType.ChromeExtension,
    fetch: fetchMock,
    onLock: () => pendingSaves.clearAll(),
  });

  const onStateChange = vi.fn();
  const router = createMessageRouter({
    runtimeId: RUNTIME_ID,
    backend,
    pendingSaves,
    onStateChange,
  });

  return {
    userKey,
    backend,
    pendingSaves,
    router,
    onStateChange,
    createdPayloads,
    updatedPayloads,
    localStorage,
  };
}

function topFrameSender(tabId: number, url: string, frameId = 0): MessageSender {
  return {
    id: RUNTIME_ID,
    url,
    frameId,
    tab: { id: tabId, url },
  };
}

function makeTrustedEvent<T extends Event>(event: T, trusted = true): T {
  Object.defineProperty(event, "isTrusted", { value: trusted, configurable: true });
  return event;
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

describe("save/update login background protocol and pending store", () => {
  it("creates, updates, skips exact match, and ignores hidden-password items", async () => {
    const userKey = generateSymmetricKey();
    const existing = await makeEncryptedLogin(userKey, {
      id: "cipher-1",
      name: "GitHub",
      username: "Alice@Example.com",
      password: "old-password",
      uri: "https://github.com/login",
    });
    const hidden = await makeEncryptedLogin(userKey, {
      id: "cipher-hidden",
      name: "Hidden Login",
      username: "hidden@example.com",
      password: "secret",
      uri: "https://github.com/login",
      collectionIds: ["col-hidden"],
    });

    const env = await setupRouterEnv({
      userKey,
      ciphers: [existing, hidden],
      collections: [{ id: "col-hidden", hidePasswords: true }],
    });

    const sender = topFrameSender(10, "https://www.github.com/session");

    // 1. Exact username (case-insensitive) + exact password -> skip.
    const exactRes = await env.router(
      { type: "content/capture-login", username: "alice@example.com", password: "old-password" },
      sender,
    );
    expect(exactRes).toEqual({ ok: true, data: { prompt: null } });

    // 2. Same username (case-insensitive) + different password -> update prompt (no password returned).
    const updateRes = await env.router(
      { type: "content/capture-login", username: "alice@example.com", password: "new-password" },
      sender,
    );
    expect(updateRes.ok).toBe(true);
    const updatePrompt = (updateRes as { ok: true; data: { prompt: SavePromptMetadata } }).data
      .prompt;
    expect(updatePrompt).toMatchObject({
      mode: "update",
      host: "github.com",
      username: "Alice@Example.com",
      itemName: "GitHub",
    });
    expect("password" in updatePrompt).toBe(false);

    // Confirm update on same base domain after navigation.
    const confirmUpdate = await env.router(
      { type: "content/confirm-pending-save", promptId: updatePrompt.promptId },
      topFrameSender(10, "https://app.github.com/dashboard"),
    );
    expect(confirmUpdate).toEqual({ ok: true, data: { saved: true } });
    expect(env.updatedPayloads).toHaveLength(1);
    expect(env.updatedPayloads[0]!.id).toBe("cipher-1");
    expect(env.onStateChange).toHaveBeenCalledTimes(1);
    expect(env.pendingSaves.has(10)).toBe(false);

    // 3. New username -> create prompt with default name without leading www.
    const createRes = await env.router(
      { type: "content/capture-login", username: "bob@example.com", password: "bob-password" },
      sender,
    );
    expect(createRes.ok).toBe(true);
    const createPrompt = (createRes as { ok: true; data: { prompt: SavePromptMetadata } }).data
      .prompt;
    expect(createPrompt).toMatchObject({
      mode: "create",
      host: "github.com",
      username: "bob@example.com",
      itemName: "github.com",
    });
    expect("password" in createPrompt).toBe(false);

    const confirmCreate = await env.router(
      { type: "content/confirm-pending-save", promptId: createPrompt.promptId },
      sender,
    );
    expect(confirmCreate).toEqual({ ok: true, data: { saved: true } });
    expect(env.createdPayloads).toHaveLength(1);

    // 4. Hidden-password item is ignored so it does not match as exact/update; offers create instead.
    const hiddenRes = await env.router(
      { type: "content/capture-login", username: "hidden@example.com", password: "secret" },
      sender,
    );
    expect(hiddenRes.ok).toBe(true);
    expect(
      (hiddenRes as { ok: true; data: { prompt: SavePromptMetadata } }).data.prompt.mode,
    ).toBe("create");

    // Verify plaintext password is never written to storage.local.
    const serializedLocal = JSON.stringify(Array.from(env.localStorage.data.entries()));
    expect(serializedLocal).not.toContain("bob-password");
    expect(serializedLocal).not.toContain("new-password");
  });

  it("returns null silently when locked, disabled, or password is empty", async () => {
    const sender = topFrameSender(11, "https://example.com/login");

    const lockedEnv = await setupRouterEnv({ unlocked: false });
    expect(
      await lockedEnv.router(
        { type: "content/capture-login", username: "alice", password: "secret" },
        sender,
      ),
    ).toEqual({ ok: true, data: { prompt: null } });

    const disabledEnv = await setupRouterEnv({ savePromptEnabled: false });
    expect(
      await disabledEnv.router(
        { type: "content/capture-login", username: "alice", password: "secret" },
        sender,
      ),
    ).toEqual({ ok: true, data: { prompt: null } });

    const unlockedEnv = await setupRouterEnv();
    expect(
      await unlockedEnv.router(
        { type: "content/capture-login", username: "alice", password: "" },
        sender,
      ),
    ).toEqual({ ok: true, data: { prompt: null } });
  });

  it("rejects non-top frames and non-http(s) URLs", async () => {
    const env = await setupRouterEnv();

    const iframeCapture = await env.router(
      { type: "content/capture-login", username: "alice", password: "secret" },
      topFrameSender(12, "https://example.com/login", 2),
    );
    expect(iframeCapture.ok).toBe(false);
    expect((iframeCapture as { ok: false; error: { code: string } }).error.code).toBe("FORBIDDEN");

    const iframeConfirm = await env.router(
      { type: "content/confirm-pending-save", promptId: "p1" },
      topFrameSender(12, "https://example.com/login", 1),
    );
    expect(iframeConfirm.ok).toBe(false);
    expect((iframeConfirm as { ok: false; error: { code: string } }).error.code).toBe("FORBIDDEN");

    const iframeDismiss = await env.router(
      { type: "content/dismiss-pending-save", promptId: "p1" },
      topFrameSender(12, "https://example.com/login", 3),
    );
    expect(iframeDismiss.ok).toBe(false);
    expect((iframeDismiss as { ok: false; error: { code: string } }).error.code).toBe("FORBIDDEN");

    const fileUrlCapture = await env.router(
      { type: "content/capture-login", username: "alice", password: "secret" },
      topFrameSender(12, "file:///tmp/login.html", 0),
    );
    expect(fileUrlCapture.ok).toBe(false);
    expect((fileUrlCapture as { ok: false; error: { code: string } }).error.code).toBe(
      "INVALID_URL",
    );
  });

  it("clears pending prompts on dismiss, lock, tab close, cross-domain navigation, and TTL expiry", async () => {
    let nowMs = 1_700_000_000_000;
    const env = await setupRouterEnv({ now: () => nowMs });
    const sender = topFrameSender(20, "https://login.example.com/signin");

    // Dismiss clears pending prompt.
    const cap1 = await env.router(
      { type: "content/capture-login", username: "alice", password: "pw1" },
      sender,
    );
    const p1 = (cap1 as { ok: true; data: { prompt: SavePromptMetadata } }).data.prompt;
    expect(env.pendingSaves.has(20)).toBe(true);
    expect(
      await env.router({ type: "content/dismiss-pending-save", promptId: p1.promptId }, sender),
    ).toEqual({ ok: true, data: { dismissed: true } });
    expect(env.pendingSaves.has(20)).toBe(false);

    // Vault lock clears all pending prompts.
    await env.router({ type: "content/capture-login", username: "alice", password: "pw2" }, sender);
    expect(env.pendingSaves.has(20)).toBe(true);
    await env.router({ type: "vault/lock" }, { id: RUNTIME_ID });
    expect(env.pendingSaves.has(20)).toBe(false);

    // Tab close clears tab entry.
    env.pendingSaves.set(21, {
      mode: "create",
      url: "https://login.example.com",
      host: "example.com",
      username: "alice",
      itemName: "example.com",
      password: "pw3",
    });
    expect(env.pendingSaves.has(21)).toBe(true);
    env.pendingSaves.deleteTab(21);
    expect(env.pendingSaves.has(21)).toBe(false);

    // Navigation to same base domain survives; cross-domain clears.
    const pNav = env.pendingSaves.set(22, {
      mode: "create",
      url: "https://login.example.com/signin",
      host: "login.example.com",
      username: "alice",
      itemName: "login.example.com",
      password: "pw4",
    });
    expect(env.pendingSaves.getForTab(22, "https://app.example.com/home")).toEqual(pNav);
    expect(env.pendingSaves.getForTab(22, "https://evil.test/phish")).toBeNull();
    expect(env.pendingSaves.has(22)).toBe(false);

    // 60-second TTL expiry clears pending prompt.
    env.pendingSaves.set(23, {
      mode: "create",
      url: "https://example.com/login",
      host: "example.com",
      username: "alice",
      itemName: "example.com",
      password: "pw5",
    });
    nowMs += PENDING_SAVE_TTL_MS;
    expect(env.pendingSaves.has(23)).toBe(false);
  });

  it("blocks HTTPS downgrade, excluded subdomains, localhost/IP cross-port, and cross-site dismiss", async () => {
    const env = await setupRouterEnv();

    // HTTPS -> HTTP downgrade rejected.
    env.pendingSaves.set(30, {
      mode: "create",
      url: "https://login.example.com/signin",
      host: "example.com",
      username: "alice",
      itemName: "example.com",
      password: "pw",
    });
    expect(env.pendingSaves.getForTab(30, "http://app.example.com/home")).toBeNull();

    // Excluded subdomain (script.google.com) rejected.
    env.pendingSaves.set(31, {
      mode: "create",
      url: "https://accounts.google.com/signin",
      host: "accounts.google.com",
      username: "alice",
      itemName: "accounts.google.com",
      password: "pw",
    });
    expect(env.pendingSaves.getForTab(31, "https://script.google.com/macros")).toBeNull();

    // Localhost cross-port rejected; same origin allowed.
    const localPrompt = env.pendingSaves.set(32, {
      mode: "create",
      url: "http://localhost:3000/login",
      host: "localhost",
      username: "alice",
      itemName: "localhost",
      password: "pw",
    });
    expect(env.pendingSaves.getForTab(32, "http://localhost:3000/app")).toEqual(localPrompt);
    expect(env.pendingSaves.getForTab(32, "http://localhost:4000/app")).toBeNull();

    // IP cross-port rejected.
    env.pendingSaves.set(33, {
      mode: "create",
      url: "http://127.0.0.1:3000/login",
      host: "127.0.0.1",
      username: "alice",
      itemName: "127.0.0.1",
      password: "pw",
    });
    expect(env.pendingSaves.getForTab(33, "http://127.0.0.1:4000/app")).toBeNull();

    // Cross-site dismiss is rejected; same-site dismiss succeeds.
    const cap = await env.router(
      { type: "content/capture-login", username: "alice", password: "pw" },
      topFrameSender(34, "https://login.example.com/signin"),
    );
    const prompt = (cap as { ok: true; data: { prompt: SavePromptMetadata } }).data.prompt;
    expect(
      await env.router(
        { type: "content/dismiss-pending-save", promptId: prompt.promptId },
        topFrameSender(34, "https://evil.test/"),
      ),
    ).toEqual({ ok: true, data: { dismissed: false } });
    expect(env.pendingSaves.has(34)).toBe(true);
  });

  it("allows retry after transient confirm error and skips two-step empty-username exact password", async () => {
    const userKey = generateSymmetricKey();
    const existing = await makeEncryptedLogin(userKey, {
      id: "cipher-2step",
      name: "Example",
      username: "alice@example.com",
      password: "saved-password",
      uri: "https://example.com/login",
    });

    const localStorage = createMemoryStorage();
    const sessionStorage = createMemoryStorage();
    const snapshotStore = new SnapshotStore(localStorage);
    const sessionStore = new SessionStore(sessionStorage);
    const settingsStore = new SettingsStore(localStorage);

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
        profile: { id: TEST_ACCOUNT_ID, email: TEST_EMAIL, organizations: [] },
        ciphers: [existing],
        collections: [],
      },
    });
    await sessionStore.save({
      accountKey: `https://vault.example.com#${TEST_ACCOUNT_ID}`,
      accountId: TEST_ACCOUNT_ID,
      userKey,
      orgKeys: new Map(),
      accessToken: "access-1",
    });

    let failOnce = true;
    const fetchMock: FetchLike = async (_input, init) => {
      if (failOnce) {
        failOnce = false;
        return jsonResponse({ message: "Temporary outage" }, 503);
      }
      const body = JSON.parse(String(init?.body ?? "{}"));
      return jsonResponse({ ...body, id: "created-retry", revisionDate: "2026-02-01T00:00:00.000Z" });
    };

    const pendingSaves = new PendingSaveStore();
    const backend = new StandaloneBackend({
      snapshotStore,
      sessionStore,
      settingsStore,
      localStorage,
      deviceType: DeviceType.ChromeExtension,
      fetch: fetchMock,
      onLock: () => pendingSaves.clearAll(),
    });
    const router = createMessageRouter({ runtimeId: RUNTIME_ID, backend, pendingSaves });
    const sender = topFrameSender(40, "https://example.com/login");

    // Two-step empty-username login with already-saved password is skipped.
    expect(
      await router({ type: "content/capture-login", username: "", password: "saved-password" }, sender),
    ).toEqual({ ok: true, data: { prompt: null } });

    // Capture a new login, fail once with 503, then retry and succeed.
    const cap = await router(
      { type: "content/capture-login", username: "bob@example.com", password: "new-password" },
      sender,
    );
    const prompt = (cap as { ok: true; data: { prompt: SavePromptMetadata } }).data.prompt;

    const firstAttempt = await router(
      { type: "content/confirm-pending-save", promptId: prompt.promptId },
      sender,
    );
    expect(firstAttempt.ok).toBe(false);
    expect(pendingSaves.has(40)).toBe(true);

    const retryAttempt = await router(
      { type: "content/confirm-pending-save", promptId: prompt.promptId },
      sender,
    );
    expect(retryAttempt).toEqual({ ok: true, data: { saved: true } });
    expect(pendingSaves.has(40)).toBe(false);

    // Direct backend.lock() clears pendingSaves via onLock.
    await router(
      { type: "content/capture-login", username: "carol@example.com", password: "pw" },
      sender,
    );
    expect(pendingSaves.has(40)).toBe(true);
    await backend.lock();
    expect(pendingSaves.has(40)).toBe(false);
  });
});

describe("save prompt capture and closed Shadow DOM toast", () => {
  let capturedShadowRoot: ShadowRoot | null = null;
  let capturedAttachMode: ShadowRootMode | null = null;
  let origAttachShadow: typeof Element.prototype.attachShadow;

  beforeEach(() => {
    document.body.innerHTML = "";
    document.querySelectorAll("govault-save-host").forEach((n) => n.remove());
    capturedShadowRoot = null;
    capturedAttachMode = null;

    origAttachShadow = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init: ShadowRootInit): ShadowRoot {
      capturedAttachMode = init.mode;
      const root = origAttachShadow.call(this, init);
      capturedShadowRoot = root;
      return root;
    };
  });

  afterEach(() => {
    Element.prototype.attachShadow = origAttachShadow;
    document.querySelectorAll("govault-save-host").forEach((n) => n.remove());
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("captures form submit and SPA click without double-capturing and leaves page DOM untouched", async () => {
    const form = document.createElement("form");
    const userInput = document.createElement("input");
    userInput.type = "email";
    userInput.name = "email";
    userInput.value = "alice@example.com";
    const passInput = document.createElement("input");
    passInput.type = "password";
    passInput.name = "password";
    passInput.value = "super-secret-123";
    const submitBtn = document.createElement("button");
    submitBtn.type = "submit";
    submitBtn.textContent = "Sign in";
    form.append(userInput, passInput, submitBtn);
    document.body.append(form);
    const snapshotHtml = document.body.innerHTML;

    const transport: SavePromptTransport = {
      captureLogin: vi.fn(async () => ({
        ok: true as const,
        data: {
          prompt: {
            promptId: "prompt-1",
            mode: "create" as const,
            host: "example.com",
            username: "alice@example.com",
            itemName: "example.com",
          },
        },
      })),
      confirmSave: vi.fn(async () => ({ ok: true as const, data: { saved: true as const } })),
      dismissSave: vi.fn(async () => ({ ok: true as const, data: { dismissed: true } })),
    };

    let nowMs = 1000;
    const controller = createSavePromptController(document, window, transport, {
      now: () => nowMs,
    });

    // Clicking submit button followed immediately by form submit deduplicates to one capture.
    submitBtn.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), true));
    form.dispatchEvent(
      makeTrustedEvent(new Event("submit", { bubbles: true, cancelable: true }), true),
    );
    await flushMicrotasks();

    expect(transport.captureLogin).toHaveBeenCalledTimes(1);
    expect(transport.captureLogin).toHaveBeenCalledWith("alice@example.com", "super-secret-123");

    // Zero host page DOM mutation inside document.body.
    expect(document.body.innerHTML).toBe(snapshotHtml);

    // Closed Shadow DOM host mounted on documentElement.
    const host = document.querySelector("govault-save-host");
    expect(host).not.toBeNull();
    expect(host?.shadowRoot).toBeNull();
    expect(capturedAttachMode).toBe("closed");

    // Plaintext password is never rendered inside toast.
    expect(capturedShadowRoot?.textContent).not.toContain("super-secret-123");
    expect(capturedShadowRoot?.textContent).toContain("Save login?");
    expect(capturedShadowRoot?.textContent).toContain("alice@example.com");

    controller.destroy();
  });

  it("renders textContent only, requires isTrusted on Save click, and auto-hides after Saved", async () => {
    vi.useFakeTimers();

    const transport: SavePromptTransport = {
      captureLogin: vi.fn(async () => ({ ok: true as const, data: { prompt: null } })),
      confirmSave: vi.fn(async () => ({ ok: true as const, data: { saved: true as const } })),
      dismissSave: vi.fn(async () => ({ ok: true as const, data: { dismissed: true } })),
    };

    const controller = createSavePromptController(document, window, transport);

    controller.showPrompt({
      promptId: "prompt-xss",
      mode: "update",
      host: "example.com",
      username: '<img src=x onerror="alert(1)">',
      itemName: "<b>Example</b>",
    });

    expect(capturedShadowRoot).not.toBeNull();
    expect(capturedShadowRoot!.querySelector("img")).toBeNull();
    expect(capturedShadowRoot!.querySelector("b")).toBeNull();
    expect(capturedShadowRoot!.textContent).toContain('<img src=x onerror="alert(1)">');
    expect(capturedShadowRoot!.textContent).toContain("<b>Example</b>");

    const updateBtn = Array.from(capturedShadowRoot!.querySelectorAll("button")).find(
      (b) => b.textContent === "Update",
    )!;

    // Untrusted click must be ignored.
    updateBtn.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), false));
    await flushMicrotasks();
    expect(transport.confirmSave).not.toHaveBeenCalled();

    // Trusted click confirms save, shows Saved, and auto-hides.
    updateBtn.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), true));
    await flushMicrotasks();
    expect(transport.confirmSave).toHaveBeenCalledWith("prompt-xss");
    expect(capturedShadowRoot!.textContent).toContain("Saved");

    vi.advanceTimersByTime(1700);
    expect(document.querySelector("govault-save-host")).toBeNull();

    controller.destroy();
  });

  it("dismisses on Escape key and Not now button", async () => {
    const transport: SavePromptTransport = {
      captureLogin: vi.fn(async () => ({ ok: true as const, data: { prompt: null } })),
      confirmSave: vi.fn(async () => ({ ok: true as const, data: { saved: true as const } })),
      dismissSave: vi.fn(async () => ({ ok: true as const, data: { dismissed: true } })),
    };

    const controller = createSavePromptController(document, window, transport);

    controller.showPrompt({
      promptId: "prompt-esc",
      mode: "create",
      host: "example.com",
      username: "alice",
      itemName: "example.com",
    });
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await flushMicrotasks();
    expect(transport.dismissSave).toHaveBeenCalledWith("prompt-esc");
    expect(document.querySelector("govault-save-host")).toBeNull();

    controller.showPrompt({
      promptId: "prompt-notnow",
      mode: "create",
      host: "example.com",
      username: "alice",
      itemName: "example.com",
    });
    const notNowBtn = Array.from(capturedShadowRoot!.querySelectorAll("button")).find(
      (b) => b.textContent === "Not now",
    )!;
    notNowBtn.click();
    await flushMicrotasks();
    expect(transport.dismissSave).toHaveBeenCalledWith("prompt-notnow");
    expect(document.querySelector("govault-save-host")).toBeNull();

    controller.destroy();
  });

  it("ignores untrusted submit/click events and masked OTP/CVV password inputs", async () => {
    const form = document.createElement("form");
    const userInput = document.createElement("input");
    userInput.type = "email";
    userInput.value = "alice@example.com";
    const passInput = document.createElement("input");
    passInput.type = "password";
    passInput.value = "secret-password";
    const submitBtn = document.createElement("button");
    submitBtn.type = "submit";
    submitBtn.textContent = "Sign in";
    form.append(userInput, passInput, submitBtn);

    const otpForm = document.createElement("form");
    const otpInput = document.createElement("input");
    otpInput.type = "password";
    otpInput.autocomplete = "one-time-code";
    otpInput.value = "123456";
    const otpBtn = document.createElement("button");
    otpBtn.type = "submit";
    otpBtn.textContent = "Verify";
    otpForm.append(otpInput, otpBtn);

    document.body.append(form, otpForm);

    const transport: SavePromptTransport = {
      captureLogin: vi.fn(async () => ({ ok: true as const, data: { prompt: null } })),
      confirmSave: vi.fn(async () => ({ ok: true as const, data: { saved: true as const } })),
      dismissSave: vi.fn(async () => ({ ok: true as const, data: { dismissed: true } })),
    };

    const controller = createSavePromptController(document, window, transport);

    // Untrusted synthetic click and submit are ignored.
    submitBtn.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), false));
    form.dispatchEvent(
      makeTrustedEvent(new Event("submit", { bubbles: true, cancelable: true }), false),
    );
    await flushMicrotasks();
    expect(transport.captureLogin).not.toHaveBeenCalled();

    // Trusted submit on a masked OTP input[type="password"] is ignored.
    otpBtn.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), true));
    otpForm.dispatchEvent(
      makeTrustedEvent(new Event("submit", { bubbles: true, cancelable: true }), true),
    );
    await flushMicrotasks();
    expect(transport.captureLogin).not.toHaveBeenCalled();

    controller.destroy();
  });

  it("skips save-prompt updates for reprompt items and rejects confirm-pending-save with REPROMPT_REQUIRED", async () => {
    const userKey = generateSymmetricKey();
    const repromptCipher = await makeEncryptedLogin(userKey, {
      id: "cipher-reprompt",
      name: "Protected Bank",
      username: "alice@example.com",
      password: "old-password",
      uri: "https://bank.example.com/login",
      reprompt: 1,
    });

    const { router, pendingSaves, updatedPayloads } = await setupRouterEnv({
      userKey,
      ciphers: [repromptCipher],
    });

    const sender: MessageSender = {
      id: RUNTIME_ID,
      frameId: 0,
      url: "https://bank.example.com/login",
      tab: { id: 42, url: "https://bank.example.com/login" },
    };

    const capture = await router(
      {
        type: "content/capture-login",
        username: "alice@example.com",
        password: "new-password",
      },
      sender,
    );
    expect(capture).toEqual({ ok: true, data: { prompt: null } });

    const pending = pendingSaves.set(42, {
      mode: "update",
      url: "https://bank.example.com/login",
      host: "bank.example.com",
      itemName: "Protected Bank",
      username: "alice@example.com",
      password: "new-password",
      cipherId: "cipher-reprompt",
    });

    const confirm = await router(
      {
        type: "content/confirm-pending-save",
        promptId: pending.promptId,
      },
      sender,
    );
    expect(confirm.ok).toBe(false);
    if (!confirm.ok) {
      expect(confirm.error.code).toBe("REPROMPT_REQUIRED");
    }
    expect(updatedPayloads).toHaveLength(0);
  });
});
