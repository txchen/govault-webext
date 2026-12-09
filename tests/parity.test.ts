import { beforeEach, describe, expect, it, vi } from "vitest";
import { applyCardFill, applyIdentityFill } from "../src/autofill/fill";
import { DeviceType, type FetchLike, type RawSyncPayload } from "../src/core/api/client";
import { StandaloneBackend } from "../src/core/backend/standalone";
import { CipherType, encryptCipher, type CipherRecord } from "../src/core/crypto/cipher";
import { deriveMasterKey, KdfType, type KdfConfig } from "../src/core/crypto/kdf";
import {
  encryptBytes,
  formatEncString,
  generateSymmetricKey,
  stretchMasterKey,
  symmetricKeyToBytes,
} from "../src/core/crypto/symmetric";
import { createMessageRouter, type TabsAdapter } from "../src/core/messaging/protocol";
import {
  normalizeBlockedDomain,
  SessionStore,
  SettingsStore,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { SnapshotStore } from "../src/core/storage/snapshot";

const TEST_EMAIL = "alice@example.com";
const TEST_PASSWORD = "correct-horse-battery-staple";
const TEST_KDF: KdfConfig = { type: KdfType.PBKDF2, iterations: 5000 };
const RUNTIME_ID = "govault-test-runtime";

function createStorageAdapter(): SessionStorageAdapter {
  const data = new Map<string, unknown>();
  return {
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

async function createUnlockedBackend() {
  const masterKey = await deriveMasterKey(TEST_PASSWORD, TEST_EMAIL, TEST_KDF);
  const stretched = await stretchMasterKey(masterKey);
  const userKey = generateSymmetricKey();
  const protectedKey = formatEncString(
    await encryptBytes(symmetricKeyToBytes(userKey), stretched),
  );

  const plainCiphers: CipherRecord[] = [
    {
      id: "login-1",
      type: CipherType.Login,
      revisionDate: "2026-01-01T00:00:00Z",
      name: "Example",
      reprompt: 1,
      login: {
        username: "alice",
        password: "secret-password",
        uris: [{ uri: "https://example.com/login" }],
      },
    },
    {
      id: "card-1",
      type: CipherType.Card,
      revisionDate: "2026-01-02T00:00:00Z",
      name: "Personal Visa",
      card: {
        cardholderName: "Alice Example",
        brand: "Visa",
        number: "4111111111114242",
        expMonth: "5",
        expYear: "2028",
        code: "789",
      },
    },
    {
      id: "identity-1",
      type: CipherType.Identity,
      revisionDate: "2026-01-03T00:00:00Z",
      name: "Home Profile",
      identity: {
        firstName: "Alice",
        middleName: "M",
        lastName: "Example",
        email: "alice@example.com",
        phone: "+1 555 0100",
        address1: "123 Main St",
        address2: "Apt 4B",
        city: "Seattle",
        state: "WA",
        postalCode: "98101",
        country: "US",
        company: "Acme Corp",
        username: "alice_ex",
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
    folders: [],
    collections: [],
    ciphers: encryptedCiphers,
    policies: [],
    domains: null,
  };

  const fetchMock: FetchLike = async (url) => {
    const u = String(url);
    if (u.endsWith("/accounts/prelogin")) {
      return jsonResponse({ kdf: TEST_KDF.type, kdfIterations: TEST_KDF.iterations });
    }
    if (u.endsWith("/connect/token")) {
      return jsonResponse({
        access_token: "access-token-1",
        refresh_token: "refresh-token-1",
        expires_in: 3600,
        token_type: "Bearer",
        Key: protectedKey,
      });
    }
    if (u.endsWith("/sync")) {
      return jsonResponse(syncPayload);
    }
    return jsonResponse({}, 404);
  };

  const localStorage = createStorageAdapter();
  const sessionStorage = createStorageAdapter();
  const backend = new StandaloneBackend({
    snapshotStore: new SnapshotStore(localStorage),
    sessionStore: new SessionStore(sessionStorage),
    settingsStore: new SettingsStore(localStorage),
    localStorage,
    deviceType: DeviceType.ChromeExtension,
    fetch: fetchMock,
  });

  const loginResult = await backend.login({
    server: "us",
    email: TEST_EMAIL,
    masterPassword: TEST_PASSWORD,
  });
  expect(loginResult.status).toBe("authenticated");

  return { backend };
}

describe("blocked domains", () => {
  it("suppresses inline matches and save prompts for exact and subdomain matches while keeping popup matches", async () => {
    const { backend } = await createUnlockedBackend();
    const tabs: TabsAdapter = {
      get: async () => ({ id: 1, url: "https://app.example.com/login" }),
      sendMessage: async () => ({ filled: true }),
    };
    const router = createMessageRouter({ runtimeId: RUNTIME_ID, backend, tabs });

    const updated = await backend.updateSettings({
      blockedDomains: ["HTTPS://Example.COM/path", "example.com", "  "],
    });
    expect(updated.blockedDomains).toEqual(["example.com"]);

    const exactMatches = await router(
      { type: "content/list-matches" },
      { id: RUNTIME_ID, tab: { id: 1, url: "https://example.com/login" }, url: "https://example.com/login", frameId: 0 },
    );
    expect(exactMatches).toEqual({
      ok: false,
      error: { code: "INLINE_DISABLED", message: "Inline autofill is disabled for this domain." },
    });

    const subMatches = await router(
      { type: "content/list-matches" },
      { id: RUNTIME_ID, tab: { id: 1, url: "https://app.example.com/login" }, url: "https://app.example.com/login", frameId: 0 },
    );
    expect(subMatches.ok).toBe(false);
    if (!subMatches.ok) {
      expect(subMatches.error.code).toBe("INLINE_DISABLED");
    }

    const otherMatches = await router(
      { type: "content/list-matches" },
      { id: RUNTIME_ID, tab: { id: 2, url: "https://other.org/login" }, url: "https://other.org/login", frameId: 0 },
    );
    expect(otherMatches).toEqual({ ok: true, data: [] });

    const exactCapture = await router(
      { type: "content/capture-login", username: "bob", password: "new-password" },
      { id: RUNTIME_ID, tab: { id: 1, url: "https://example.com/login" }, url: "https://example.com/login", frameId: 0 },
    );
    expect(exactCapture).toEqual({ ok: true, data: { prompt: null } });

    const subCapture = await router(
      { type: "content/capture-login", username: "bob", password: "new-password" },
      { id: RUNTIME_ID, tab: { id: 1, url: "https://sub.example.com/login" }, url: "https://sub.example.com/login", frameId: 0 },
    );
    expect(subCapture).toEqual({ ok: true, data: { prompt: null } });

    const popupMatches = await router(
      { type: "vault/matches-for-tab", tabId: 1 },
      { id: RUNTIME_ID },
    );
    expect(popupMatches.ok).toBe(true);
    if (popupMatches.ok) {
      expect((popupMatches.data as unknown[]).length).toBe(1);
    }
  });

  it("normalizes wildcard and leading/trailing dot domains and rejects invalid wildcards", () => {
    expect(normalizeBlockedDomain("https://*.example.com/login")).toBe("example.com");
    expect(normalizeBlockedDomain("*.Example.COM")).toBe("example.com");
    expect(normalizeBlockedDomain(".example.com.")).toBe("example.com");
    expect(normalizeBlockedDomain("*")).toBe("");
    expect(normalizeBlockedDomain("https://*/path")).toBe("");
    expect(normalizeBlockedDomain("foo..bar.com")).toBe("");
  });
});

describe("master-password reprompt verification", () => {
  it("verifies valid and invalid passwords without mutating session state and rejects content scripts", async () => {
    const { backend } = await createUnlockedBackend();
    const router = createMessageRouter({ runtimeId: RUNTIME_ID, backend });

    expect(await backend.verifyMasterPassword(TEST_PASSWORD)).toBe(true);
    expect(await backend.verifyMasterPassword("wrong-password")).toBe(false);
    expect(await backend.verifyMasterPassword("")).toBe(false);
    expect((await backend.getStatus()).state).toBe("unlocked");

    const privilegedOk = await router(
      { type: "vault/verify-master-password", masterPassword: TEST_PASSWORD },
      { id: RUNTIME_ID },
    );
    expect(privilegedOk).toEqual({ ok: true, data: { valid: true } });

    const privilegedBad = await router(
      { type: "vault/verify-master-password", masterPassword: "nope" },
      { id: RUNTIME_ID },
    );
    expect(privilegedBad).toEqual({ ok: true, data: { valid: false } });

    const fromContent = await router(
      { type: "vault/verify-master-password", masterPassword: TEST_PASSWORD },
      { id: RUNTIME_ID, tab: { id: 1, url: "https://example.com" }, url: "https://example.com", frameId: 0 },
    );
    expect(fromContent.ok).toBe(false);
    if (!fromContent.ok) {
      expect(fromContent.error.code).toBe("FORBIDDEN");
    }

    const inlineReprompt = await router(
      { type: "content/fill-item", id: "login-1", revision: "2026-01-01T00:00:00Z" },
      {
        id: RUNTIME_ID,
        tab: { id: 1, url: "https://example.com/login" },
        url: "https://example.com/login",
        frameId: 0,
      },
    );
    expect(inlineReprompt.ok).toBe(false);
    if (!inlineReprompt.ok) {
      expect(inlineReprompt.error.code).toBe("REPROMPT_REQUIRED");
    }
  });
});

describe("card and identity autofill", () => {
  beforeEach(() => {
    document.body.innerHTML = "";
  });

  it("fills card fields via autocomplete tokens and name/id fallbacks while dispatching events", () => {
    document.body.innerHTML = `
      <form>
        <input id="holder" autocomplete="cc-name" />
        <input id="num" name="card_number" />
        <input id="exp" autocomplete="cc-exp" />
        <select id="month" autocomplete="cc-exp-month">
          <option value="">Month</option>
          <option value="05">05 - May</option>
        </select>
        <select id="year" autocomplete="cc-exp-year">
          <option value="">Year</option>
          <option value="2028">2028</option>
        </select>
        <input id="cvv" name="cvv" type="password" />
      </form>
    `;

    const events: string[] = [];
    for (const el of document.querySelectorAll("input, select")) {
      el.addEventListener("input", () => events.push(`${el.id}:input`));
      el.addEventListener("change", () => events.push(`${el.id}:change`));
    }

    const result = applyCardFill(document, {
      cardholderName: "Alice Example",
      number: "4111111111114242",
      expMonth: "5",
      expYear: "2028",
      code: "789",
    });

    expect(result).toEqual({ filled: true, filledCount: 6 });
    expect((document.getElementById("holder") as HTMLInputElement).value).toBe("Alice Example");
    expect((document.getElementById("num") as HTMLInputElement).value).toBe("4111111111114242");
    expect((document.getElementById("exp") as HTMLInputElement).value).toBe("05/28");
    expect((document.getElementById("month") as HTMLSelectElement).value).toBe("05");
    expect((document.getElementById("year") as HTMLSelectElement).value).toBe("2028");
    expect((document.getElementById("cvv") as HTMLInputElement).value).toBe("789");
    expect(events).toContain("num:input");
    expect(events).toContain("num:change");
    expect(events).toContain("month:change");
  });

  it("fills identity fields via autocomplete tokens and fallbacks while dispatching events", () => {
    document.body.innerHTML = `
      <form>
        <input id="fn" autocomplete="given-name" />
        <input id="ln" autocomplete="family-name" />
        <input id="full" autocomplete="name" />
        <input id="mail" type="email" />
        <input id="phone" autocomplete="tel" />
        <input id="addr1" autocomplete="address-line1" />
        <input id="city" name="city" />
        <input id="state" autocomplete="address-level1" />
        <input id="zip" name="postal_code" />
        <input id="country" autocomplete="country" />
        <input id="org" autocomplete="organization" />
        <input id="pw" type="password" name="password" />
      </form>
    `;

    const inputSpy = vi.fn();
    const changeSpy = vi.fn();
    document.getElementById("zip")!.addEventListener("input", inputSpy);
    document.getElementById("zip")!.addEventListener("change", changeSpy);

    const result = applyIdentityFill(document, {
      firstName: "Alice",
      lastName: "Example",
      email: "alice@example.com",
      phone: "+1 555 0100",
      address1: "123 Main St",
      city: "Seattle",
      state: "WA",
      postalCode: "98101",
      country: "US",
      company: "Acme Corp",
    });

    expect(result).toEqual({ filled: true, filledCount: 11 });
    expect((document.getElementById("fn") as HTMLInputElement).value).toBe("Alice");
    expect((document.getElementById("ln") as HTMLInputElement).value).toBe("Example");
    expect((document.getElementById("full") as HTMLInputElement).value).toBe("Alice Example");
    expect((document.getElementById("mail") as HTMLInputElement).value).toBe("alice@example.com");
    expect((document.getElementById("phone") as HTMLInputElement).value).toBe("+1 555 0100");
    expect((document.getElementById("addr1") as HTMLInputElement).value).toBe("123 Main St");
    expect((document.getElementById("city") as HTMLInputElement).value).toBe("Seattle");
    expect((document.getElementById("state") as HTMLInputElement).value).toBe("WA");
    expect((document.getElementById("zip") as HTMLInputElement).value).toBe("98101");
    expect((document.getElementById("country") as HTMLInputElement).value).toBe("US");
    expect((document.getElementById("org") as HTMLInputElement).value).toBe("Acme Corp");
    expect((document.getElementById("pw") as HTMLInputElement).value).toBe("");
    expect(inputSpy).toHaveBeenCalledTimes(1);
    expect(changeSpy).toHaveBeenCalledTimes(1);
  });

  it("skips search and 1x1 hidden inputs and formats YYYY-MM on month inputs", () => {
    document.body.innerHTML = `
      <form>
        <input id="search-mail" type="search" name="email" />
        <input id="search-box" type="text" role="searchbox" name="city" />
        <input id="tiny-card" type="text" autocomplete="cc-number" />
        <input id="visible-month" type="month" autocomplete="cc-exp" />
        <input id="visible-city" type="text" name="city" />
        <input id="unit-field" type="text" name="unit" />
      </form>
    `;

    vi.spyOn(document.body, "getBoundingClientRect").mockReturnValue({
      width: 1024,
      height: 768,
      top: 0,
      left: 0,
      right: 1024,
      bottom: 768,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    const rectFor = (width: number, height: number): DOMRect => ({
      width,
      height,
      top: 0,
      left: 0,
      right: width,
      bottom: height,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    vi.spyOn(document.getElementById("tiny-card")!, "getBoundingClientRect").mockReturnValue(
      rectFor(1, 1),
    );
    vi.spyOn(document.getElementById("visible-month")!, "getBoundingClientRect").mockReturnValue(
      rectFor(180, 32),
    );
    vi.spyOn(document.getElementById("visible-city")!, "getBoundingClientRect").mockReturnValue(
      rectFor(180, 32),
    );
    vi.spyOn(document.getElementById("unit-field")!, "getBoundingClientRect").mockReturnValue(
      rectFor(180, 32),
    );

    const cardResult = applyCardFill(document, {
      number: "4111111111114242",
      expMonth: "5",
      expYear: "2028",
    });
    expect(cardResult).toEqual({ filled: true, filledCount: 1 });
    expect((document.getElementById("tiny-card") as HTMLInputElement).value).toBe("");
    expect((document.getElementById("visible-month") as HTMLInputElement).value).toBe("2028-05");

    const idResult = applyIdentityFill(document, {
      email: "alice@example.com",
      city: "Seattle",
      address2: "Apt 4B",
    });
    expect(idResult).toEqual({ filled: true, filledCount: 1 });
    expect((document.getElementById("search-mail") as HTMLInputElement).value).toBe("");
    expect((document.getElementById("search-box") as HTMLInputElement).value).toBe("");
    expect((document.getElementById("unit-field") as HTMLInputElement).value).toBe("");
    expect((document.getElementById("visible-city") as HTMLInputElement).value).toBe("Seattle");

    vi.restoreAllMocks();
  });

  it("exposes card and identity details and enforces top-frame privileged routing", async () => {
    const { backend } = await createUnlockedBackend();
    const sendMessage = vi.fn(async () => ({ filled: true, filledCount: 4 }));
    const tabs: TabsAdapter = {
      get: async () => ({ id: 7, url: "https://shop.example.com/checkout" }),
      sendMessage,
    };
    const router = createMessageRouter({ runtimeId: RUNTIME_ID, backend, tabs });

    const cardDetail = await backend.getCipher("card-1");
    expect(cardDetail.card?.number).toBe("4111111111114242");
    expect(cardDetail.card?.code).toBe("789");

    const idDetail = await backend.getCipher("identity-1");
    expect(idDetail.identity?.firstName).toBe("Alice");
    expect(idDetail.identity?.postalCode).toBe("98101");

    const cardFill = await router(
      {
        type: "vault/fill-card",
        tabId: 7,
        id: "card-1",
        expectedUrl: "https://shop.example.com/checkout",
      },
      { id: RUNTIME_ID },
    );
    expect(cardFill).toEqual({ ok: true, data: { filled: true, filledCount: 4 } });
    expect(sendMessage).toHaveBeenLastCalledWith(
      7,
      expect.objectContaining({
        type: "content/apply-card-fill",
        expectedUrl: "https://shop.example.com/checkout",
        card: cardDetail.card,
      }),
      { frameId: 0 },
    );

    const idFill = await router(
      {
        type: "vault/fill-identity",
        tabId: 7,
        id: "identity-1",
        expectedUrl: "https://shop.example.com/checkout",
      },
      { id: RUNTIME_ID },
    );
    expect(idFill).toEqual({ ok: true, data: { filled: true, filledCount: 4 } });

    sendMessage.mockClear();
    const mismatchCard = await router(
      {
        type: "vault/fill-card",
        tabId: 7,
        id: "card-1",
        expectedUrl: "https://other.example.com/checkout",
      },
      { id: RUNTIME_ID },
    );
    expect(mismatchCard.ok).toBe(false);
    if (!mismatchCard.ok) {
      expect(mismatchCard.error.code).toBe("ORIGIN_MISMATCH");
    }
    expect(sendMessage).not.toHaveBeenCalled();

    const mismatchId = await router(
      {
        type: "vault/fill-identity",
        tabId: 7,
        id: "identity-1",
        expectedUrl: "https://other.example.com/checkout",
      },
      { id: RUNTIME_ID },
    );
    expect(mismatchId.ok).toBe(false);
    if (!mismatchId.ok) {
      expect(mismatchId.error.code).toBe("ORIGIN_MISMATCH");
    }
    expect(sendMessage).not.toHaveBeenCalled();

    const subframeCard = await router(
      {
        type: "vault/fill-card",
        tabId: 7,
        id: "card-1",
        expectedUrl: "https://shop.example.com/checkout",
        frameId: 2,
      },
      { id: RUNTIME_ID },
    );
    expect(subframeCard.ok).toBe(false);
    if (!subframeCard.ok) {
      expect(subframeCard.error.code).toBe("FORBIDDEN");
    }

    const contentCard = await router(
      {
        type: "vault/fill-card",
        tabId: 7,
        id: "card-1",
        expectedUrl: "https://shop.example.com/checkout",
      },
      { id: RUNTIME_ID, tab: { id: 7, url: "https://shop.example.com" }, url: "https://shop.example.com", frameId: 0 },
    );
    expect(contentCard.ok).toBe(false);
    if (!contentCard.ok) {
      expect(contentCard.error.code).toBe("FORBIDDEN");
    }
  });
});
