import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import PopupApp from "../entrypoints/popup/App.vue";
import type { BackendStatus, CipherDetail, CipherSummary, MatchSummary } from "../src/core/backend/types";
import type { MessageResponse, PrivilegedRequest } from "../src/core/messaging/protocol";

const CAPABILITIES = {
  canSearchAll: true,
  canViewCipherDetail: true,
  canEditVault: true,
  canSync: true,
  canLockLocally: true,
  canManageAuthLocally: true,
};

function makeStatus(overrides: Partial<BackendStatus>): BackendStatus {
  return {
    mode: "standalone",
    state: "signed_out",
    unlockMethods: ["master_password"],
    capabilities: CAPABILITIES,
    ...overrides,
  };
}

function installBrowserMock(
  handler: (request: PrivilegedRequest) => MessageResponse | Promise<MessageResponse>,
  activeTab: { id: number; url: string } | null = { id: 7, url: "https://github.com/login" },
) {
  const sendMessage = vi.fn(async (msg: unknown) => handler(msg as PrivilegedRequest));
  const query = vi.fn(async () => (activeTab ? [activeTab] : []));
  const openOptionsPage = vi.fn();
  const listeners = new Set<(message: unknown) => void>();

  (globalThis as Record<string, unknown>).browser = {
    runtime: {
      sendMessage,
      openOptionsPage,
      onMessage: {
        addListener: (fn: (message: unknown) => void) => listeners.add(fn),
        removeListener: (fn: (message: unknown) => void) => listeners.delete(fn),
      },
    },
    tabs: {
      query,
    },
  };

  const emitRuntimeMessage = (message: unknown) => {
    for (const listener of listeners) {
      listener(message);
    }
  };

  return { sendMessage, query, openOptionsPage, emitRuntimeMessage };
}

describe("popup UI flows", () => {
  beforeEach(() => {
    delete (globalThis as Record<string, unknown>).browser;
  });

  afterEach(() => {
    delete (globalThis as Record<string, unknown>).browser;
    vi.restoreAllMocks();
  });

  it("handles sign-in with 2FA verification and transitions to unlocked view", async () => {
    let loginAttempt = 0;
    const unlockedStatus = makeStatus({
      state: "unlocked",
      email: "alice@example.com",
      serverUrl: "https://bitwarden.com",
    });

    const { sendMessage } = installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return { ok: true, data: makeStatus({ state: "signed_out" }) };
        case "vault/login":
          loginAttempt++;
          if (loginAttempt === 1) {
            return {
              ok: true,
              data: {
                status: "two_factor_required",
                challenge: {
                  providers: [0, 1],
                  supportedProviders: [0, 1],
                  emailHint: "a***@example.com",
                  providerData: {},
                },
              },
            };
          }
          return {
            ok: true,
            data: {
              status: "authenticated",
              backendStatus: unlockedStatus,
            },
          };
        case "vault/matches-for-tab":
          return { ok: true, data: [] };
        case "vault/search":
          return { ok: true, data: [] };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    await wrapper.find("#gv-email").setValue("alice@example.com");
    await wrapper.find("#gv-password").setValue("correct-horse-battery");
    await wrapper.find("form").trigger("submit");
    await flushPromises();

    expect(wrapper.text()).toContain("Two-step verification");
    expect(wrapper.find("#gv-2fa-code").exists()).toBe(true);

    await wrapper.find("#gv-2fa-code").setValue("654321");
    await wrapper.find("form").trigger("submit");
    await flushPromises();

    expect(loginAttempt).toBe(2);
    expect(sendMessage).toHaveBeenCalledWith(
      expect.objectContaining({
        type: "vault/login",
        input: expect.objectContaining({
          email: "alice@example.com",
          twoFactor: expect.objectContaining({ provider: 0, token: "654321" }),
        }),
      }),
    );
    expect(wrapper.text()).toContain("This site");
  });

  it("handles locked to unlocked transition via master password", async () => {
    const lockedStatus = makeStatus({
      state: "locked",
      email: "alice@example.com",
      serverUrl: "https://vault.example.com",
    });
    const unlockedStatus = makeStatus({
      state: "unlocked",
      email: "alice@example.com",
      serverUrl: "https://vault.example.com",
    });

    const { sendMessage } = installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return { ok: true, data: lockedStatus };
        case "vault/unlock":
          return { ok: true, data: unlockedStatus };
        case "vault/matches-for-tab":
          return { ok: true, data: [] };
        case "vault/search":
          return { ok: true, data: [] };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    expect(wrapper.text()).toContain("alice@example.com");
    expect(wrapper.text()).toContain("vault.example.com");

    await wrapper.find("#gv-unlock-password").setValue("my-master-pass");
    await wrapper.find("form").trigger("submit");
    await flushPromises();

    expect(sendMessage).toHaveBeenCalledWith({
      type: "vault/unlock",
      masterPassword: "my-master-pass",
    });
    expect(wrapper.text()).toContain("This site");
  });

  it("shows current-tab matches and sends vault/fill-tab on Fill click", async () => {
    const match: MatchSummary = {
      id: "cipher-1",
      revision: "2026-01-01T00:00:00Z",
      name: "GitHub",
      username: "octocat",
      hasTotp: true,
      reprompt: false,
    };

    const { sendMessage } = installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return { ok: true, data: makeStatus({ state: "unlocked", email: "alice@example.com" }) };
        case "vault/matches-for-tab":
          return { ok: true, data: [match] };
        case "vault/search":
          return { ok: true, data: [] };
        case "vault/fill-tab":
          return { ok: true, data: { filled: true, totp: { code: "123456", expiresAt: 9999999999 } } };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    expect(wrapper.text()).toContain("GitHub");
    expect(wrapper.text()).toContain("octocat");

    await wrapper.find('button[aria-label="Fill GitHub"]').trigger("click");
    await flushPromises();

    expect(sendMessage).toHaveBeenCalledWith({
      type: "vault/fill-tab",
      tabId: 7,
      id: "cipher-1",
      revision: "2026-01-01T00:00:00Z",
    });
    expect(wrapper.text()).toContain("Filled login and copied TOTP.");
  });

  it("displays live TOTP in item detail even when item does not match active tab", async () => {
    const otherItem: CipherSummary = {
      id: "cipher-aws",
      revision: "2026-01-01T00:00:00Z",
      type: 1,
      name: "AWS Console",
      subtitle: "admin@company.com",
      favorite: false,
      hasTotp: true,
      reprompt: false,
    };

    const detail: CipherDetail = {
      ...otherItem,
      username: "admin@company.com",
      password: "aws-secret-password",
      uris: [{ uri: "https://console.aws.amazon.com" }],
      notes: "Production root MFA",
    };

    const expiresAt = Math.floor(Date.now() / 1000) + 25;

    const { sendMessage } = installBrowserMock(
      (req) => {
        switch (req.type) {
          case "vault/status":
            return {
              ok: true,
              data: makeStatus({
                state: "unlocked",
                email: "free-user@bitwarden.com",
                serverUrl: "https://bitwarden.com",
              }),
            };
          case "vault/matches-for-tab":
            return { ok: true, data: [] };
          case "vault/search":
            return { ok: true, data: [otherItem] };
          case "vault/get-cipher":
            return { ok: true, data: detail };
          case "vault/get-cipher-totp":
            return { ok: true, data: { code: "482910", expiresAt } };
          default:
            return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
        }
      },
      { id: 7, url: "https://example.org" },
    );

    const wrapper = mount(PopupApp);
    await flushPromises();

    const itemButton = wrapper.findAll("button").find((btn) => btn.text().includes("AWS Console"));
    expect(itemButton).toBeDefined();
    await itemButton!.trigger("click");
    await flushPromises();

    expect(sendMessage).toHaveBeenCalledWith({
      type: "vault/get-cipher-totp",
      id: "cipher-aws",
    });
    expect(wrapper.find('[data-testid="totp-code"]').text()).toBe("482 910");
    expect(wrapper.find('[data-testid="totp-countdown"]').text()).toMatch(/^\d+s$/);

    wrapper.unmount();
  });

  it("shows feedback when vault/fill-tab reports filled: false", async () => {
    const match: MatchSummary = {
      id: "cipher-1",
      revision: "2026-01-01T00:00:00Z",
      name: "GitHub",
      username: "octocat",
      hasTotp: true,
      reprompt: false,
    };

    installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return { ok: true, data: makeStatus({ state: "unlocked", email: "alice@example.com" }) };
        case "vault/matches-for-tab":
          return { ok: true, data: [match] };
        case "vault/search":
          return { ok: true, data: [] };
        case "vault/fill-tab":
          return { ok: true, data: { filled: false } };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    await wrapper.find('button[aria-label="Fill GitHub"]').trigger("click");
    await flushPromises();

    expect(wrapper.text()).toContain("No login fields found on this page.");
    wrapper.unmount();
  });

  it("transitions to locked view immediately on vault/status-changed broadcast", async () => {
    const { emitRuntimeMessage } = installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return {
            ok: true,
            data: makeStatus({ state: "unlocked", email: "alice@example.com" }),
          };
        case "vault/matches-for-tab":
          return { ok: true, data: [] };
        case "vault/search":
          return { ok: true, data: [] };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();
    expect(wrapper.text()).toContain("This site");

    emitRuntimeMessage({
      type: "vault/status-changed",
      status: makeStatus({ state: "locked", email: "alice@example.com" }),
    });
    await flushPromises();

    expect(wrapper.find("#gv-unlock-password").exists()).toBe(true);
    wrapper.unmount();
  });

  it("opens Generator view and switches between Password and Passphrase modes", async () => {
    installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return { ok: true, data: makeStatus({ state: "unlocked", email: "alice@example.com" }) };
        case "vault/matches-for-tab":
          return { ok: true, data: [] };
        case "vault/search":
          return { ok: true, data: [] };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    await wrapper.find('button[aria-label="Open generator"]').trigger("click");
    await flushPromises();

    expect(wrapper.text()).toContain("Generator");
    const initialPassword = wrapper.find('[data-testid="generator-output"]').text();
    expect(initialPassword).toHaveLength(20);

    const passphraseTab = wrapper
      .findAll('button[role="tab"]')
      .find((btn) => btn.text() === "Passphrase");
    await passphraseTab!.trigger("click");
    await flushPromises();

    const passphrase = wrapper.find('[data-testid="generator-output"]').text();
    expect(passphrase.split("-")).toHaveLength(4);
    wrapper.unmount();
  });

  it("opens Create Login pre-filled with active tab URL and submits vault/create-login", async () => {
    const createdCipher: CipherDetail = {
      id: "cipher-created",
      revision: "2026-03-01T00:00:00Z",
      type: 1,
      name: "github.com",
      subtitle: "octocat",
      username: "octocat",
      password: "generated-password",
      favorite: false,
      hasTotp: false,
      reprompt: false,
      uris: [{ uri: "https://github.com/login", match: null }],
    };

    const { sendMessage } = installBrowserMock(
      (req) => {
        switch (req.type) {
          case "vault/status":
            return {
              ok: true,
              data: makeStatus({ state: "unlocked", email: "alice@example.com" }),
            };
          case "vault/matches-for-tab":
            return { ok: true, data: [] };
          case "vault/search":
            return { ok: true, data: [] };
          case "vault/create-login":
            return { ok: true, data: createdCipher };
          default:
            return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
        }
      },
      { id: 7, url: "https://github.com/login" },
    );

    const wrapper = mount(PopupApp);
    await flushPromises();

    await wrapper.find('button[aria-label="New login"]').trigger("click");
    await flushPromises();

    expect((wrapper.find("#gv-edit-name").element as HTMLInputElement).value).toBe("github.com");
    expect(
      (wrapper.find('input[aria-label="Website 1"]').element as HTMLInputElement).value,
    ).toBe("https://github.com/login");

    await wrapper.find("#gv-edit-username").setValue("octocat");

    await wrapper.find('button[aria-label="Generate password"]').trigger("click");
    await flushPromises();
    const generated = wrapper.find('[data-testid="generator-output"]').text();
    const useBtn = wrapper.findAll("button").find((btn) => btn.text().includes("Use password"));
    await useBtn!.trigger("click");
    await flushPromises();

    expect((wrapper.find("#gv-edit-password").element as HTMLInputElement).value).toBe(generated);

    await wrapper.find("form").trigger("submit");
    await flushPromises();

    expect(sendMessage).toHaveBeenCalledWith({
      type: "vault/create-login",
      input: expect.objectContaining({
        name: "github.com",
        username: "octocat",
        password: generated,
        uris: [{ uri: "https://github.com/login", match: null }],
      }),
    });
    expect(wrapper.text()).toContain("Login saved.");
    wrapper.unmount();
  });

  it("switches accounts from UnlockedView and opens LockedView for the target account", async () => {
    const accounts = [
      {
        key: "https://bitwarden.com#id-a",
        email: "alice@example.com",
        serverUrl: "https://bitwarden.com",
        serverLabel: "bitwarden.com",
        label: "alice@example.com (bitwarden.com)",
        active: true,
      },
      {
        key: "https://bitwarden.eu#id-b",
        email: "bob@example.eu",
        serverUrl: "https://bitwarden.eu",
        serverLabel: "bitwarden.eu",
        label: "bob@example.eu (bitwarden.eu)",
        active: false,
      },
    ];

    const { sendMessage } = installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return {
            ok: true,
            data: makeStatus({
              state: "unlocked",
              email: "alice@example.com",
              serverUrl: "https://bitwarden.com",
              accountLabel: "alice@example.com (bitwarden.com)",
              activeAccountKey: "https://bitwarden.com#id-a",
              accounts,
            }),
          };
        case "vault/matches-for-tab":
          return { ok: true, data: [] };
        case "vault/search":
          return { ok: true, data: [] };
        case "vault/switch-account":
          return {
            ok: true,
            data: makeStatus({
              state: "locked",
              email: "bob@example.eu",
              serverUrl: "https://bitwarden.eu",
              accountLabel: "bob@example.eu (bitwarden.eu)",
              activeAccountKey: "https://bitwarden.eu#id-b",
              accounts: accounts.map((a) => ({
                ...a,
                active: a.key === req.accountKey,
              })),
            }),
          };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    await wrapper.find('button[aria-label="Switch account"]').trigger("click");
    await flushPromises();

    const bobItem = wrapper
      .findAll('button[role="menuitem"]')
      .find((btn) => btn.text().includes("bob@example.eu (bitwarden.eu)"));
    expect(bobItem).toBeDefined();
    await bobItem!.trigger("click");
    await flushPromises();

    expect(sendMessage).toHaveBeenCalledWith({
      type: "vault/switch-account",
      accountKey: "https://bitwarden.eu#id-b",
    });
    expect(wrapper.find("#gv-unlock-password").exists()).toBe(true);
    expect(wrapper.text()).toContain("bob@example.eu (bitwarden.eu)");
    wrapper.unmount();
  });

  it("opens Add account with Back button and disables Add account at the 5-account limit", async () => {
    const oneAccount = [
      {
        key: "https://bitwarden.com#id-1",
        email: "alice@example.com",
        serverUrl: "https://bitwarden.com",
        serverLabel: "bitwarden.com",
        label: "alice@example.com (bitwarden.com)",
        active: true,
      },
    ];

    installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return {
            ok: true,
            data: makeStatus({
              state: "locked",
              email: "alice@example.com",
              serverUrl: "https://bitwarden.com",
              accountLabel: "alice@example.com (bitwarden.com)",
              activeAccountKey: "https://bitwarden.com#id-1",
              accounts: oneAccount,
            }),
          };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    await wrapper.find('button[aria-label="Switch account"]').trigger("click");
    await flushPromises();
    const addBtn = wrapper
      .findAll('button[role="menuitem"]')
      .find((btn) => btn.text().includes("Add account"));
    expect(addBtn).toBeDefined();
    await addBtn!.trigger("click");
    await flushPromises();

    expect(wrapper.text()).toContain("Add another account");
    const backBtn = wrapper.findAll("button").find((btn) => btn.text().includes("Back"));
    expect(backBtn).toBeDefined();
    await backBtn!.trigger("click");
    await flushPromises();
    expect(wrapper.find("#gv-unlock-password").exists()).toBe(true);
    wrapper.unmount();

    const fiveAccounts = Array.from({ length: 5 }, (_, idx) => ({
      key: `https://bitwarden.com#id-${idx + 1}`,
      email: `user${idx + 1}@example.com`,
      serverUrl: "https://bitwarden.com",
      serverLabel: "bitwarden.com",
      label: `user${idx + 1}@example.com (bitwarden.com)`,
      active: idx === 0,
    }));

    installBrowserMock((req) => {
      if (req.type === "vault/status") {
        return {
          ok: true,
          data: makeStatus({
            state: "locked",
            email: "user1@example.com",
            serverUrl: "https://bitwarden.com",
            accountLabel: "user1@example.com (bitwarden.com)",
            activeAccountKey: "https://bitwarden.com#id-1",
            accounts: fiveAccounts,
          }),
        };
      }
      return { ok: false, error: { code: "UNKNOWN", message: "Unexpected request" } };
    });

    const limitWrapper = mount(PopupApp);
    await flushPromises();
    await limitWrapper.find('button[aria-label="Switch account"]').trigger("click");
    await flushPromises();

    const limitBtn = limitWrapper
      .findAll('button[role="menuitem"]')
      .find((btn) => btn.text().includes("Account limit reached (5/5)"));
    expect(limitBtn).toBeDefined();
    expect((limitBtn!.element as HTMLButtonElement).disabled).toBe(true);
    limitWrapper.unmount();
  });

  it("renders Native Bridge locked and unlocked states, hiding Standalone-only controls", async () => {
    const bridgeCaps = {
      canSearchAll: false,
      canViewCipherDetail: false,
      canEditVault: false,
      canSync: false,
      canLockLocally: false,
      canManageAuthLocally: false,
    };

    const lockedBridge = makeStatus({
      mode: "native-bridge",
      state: "locked",
      accountLabel: "Work Vault",
      unlockMethods: ["touch_id"],
      capabilities: bridgeCaps,
    });

    const unlockedBridge = makeStatus({
      mode: "native-bridge",
      state: "unlocked",
      accountLabel: "Work Vault",
      unlockMethods: ["touch_id"],
      capabilities: bridgeCaps,
    });

    const match: MatchSummary = {
      id: "bridge-item-1",
      revision: "2026-01-02T03:04:05Z",
      name: "GitHub",
      username: "alice",
      hasTotp: true,
      reprompt: false,
    };

    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const { sendMessage } = installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return { ok: true, data: lockedBridge };
        case "vault/unlock":
          return { ok: true, data: unlockedBridge };
        case "vault/matches-for-tab":
          return { ok: true, data: [match] };
        case "vault/get-secret":
          return { ok: true, data: { username: "alice", password: "bridge-password" } };
        case "vault/get-totp":
          return { ok: true, data: { code: "654321", expiresAt: 1767323100 } };
        case "clipboard/schedule-clear":
          return { ok: true, data: { scheduled: true } };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: `Unexpected: ${req.type}` } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    expect(wrapper.text()).toContain("Work Vault");
    const unlockBtn = wrapper
      .findAll("button")
      .find((btn) => btn.text().includes("Unlock with GoVault Desktop"));
    expect(unlockBtn).toBeDefined();

    await unlockBtn!.trigger("click");
    await flushPromises();

    expect(sendMessage).toHaveBeenCalledWith({ type: "vault/unlock" });
    expect(wrapper.text()).toContain("This site");
    expect(wrapper.text()).toContain("GitHub");

    // Standalone-only controls are hidden
    expect(wrapper.find('button[aria-label="New login"]').exists()).toBe(false);
    expect(wrapper.find('button[aria-label="Open generator"]').exists()).toBe(false);
    expect(wrapper.find('button[aria-label="Sync vault"]').exists()).toBe(false);
    expect(wrapper.find('button[aria-label="Lock vault"]').exists()).toBe(false);
    expect(wrapper.find('button[aria-label="Switch account"]').exists()).toBe(false);
    expect(wrapper.find('input[aria-label="Search vault"]').exists()).toBe(false);

    // Copy password and TOTP use selection-based bridge routes
    await wrapper.find('button[aria-label="Copy password for GitHub"]').trigger("click");
    await flushPromises();
    expect(sendMessage).toHaveBeenCalledWith({
      type: "vault/get-secret",
      selection: {
        url: "https://github.com/login",
        id: "bridge-item-1",
        revision: "2026-01-02T03:04:05Z",
      },
    });
    expect(writeText).toHaveBeenCalledWith("bridge-password");

    await wrapper.find('button[aria-label="Copy TOTP for GitHub"]').trigger("click");
    await flushPromises();
    expect(sendMessage).toHaveBeenCalledWith({
      type: "vault/get-totp",
      selection: {
        url: "https://github.com/login",
        id: "bridge-item-1",
        revision: "2026-01-02T03:04:05Z",
      },
    });
    expect(writeText).toHaveBeenCalledWith("654321");
    wrapper.unmount();
  });

  it("renders Native Bridge pairing flow with 6-digit comparison code", async () => {
    const bridgeCaps = {
      canSearchAll: false,
      canViewCipherDetail: false,
      canEditVault: false,
      canSync: false,
      canLockLocally: false,
      canManageAuthLocally: false,
    };

    let resolvePair!: (value: MessageResponse) => void;
    const { sendMessage } = installBrowserMock((req) => {
      switch (req.type) {
        case "vault/status":
          return {
            ok: true,
            data: makeStatus({
              mode: "native-bridge",
              state: "signed_out",
              unlockMethods: [],
              capabilities: bridgeCaps,
            }),
          };
        case "bridge/pair":
          return new Promise<MessageResponse>((resolve) => {
            resolvePair = resolve;
          });
        case "vault/matches-for-tab":
          return { ok: true, data: [] };
        default:
          return { ok: false, error: { code: "UNKNOWN", message: `Unexpected: ${req.type}` } };
      }
    });

    const wrapper = mount(PopupApp);
    await flushPromises();

    expect(wrapper.text()).toContain("Pair with GoVault Desktop");
    const pairBtn = wrapper
      .findAll("button")
      .find((btn) => btn.text().trim() === "Pair");
    expect(pairBtn).toBeDefined();

    await pairBtn!.trigger("click");
    await flushPromises();

    expect(wrapper.text()).toContain("Compare this code in GoVault Desktop");
    const pairCall = sendMessage.mock.calls.find(
      (call) => (call[0] as { type?: string })?.type === "bridge/pair",
    );
    expect(pairCall).toBeDefined();
    const sentCode = (pairCall![0] as { code?: string }).code ?? "";
    expect(sentCode).toMatch(/^[0-9]{6}$/);

    resolvePair({
      ok: true,
      data: makeStatus({
        mode: "native-bridge",
        state: "unlocked",
        accountLabel: "Work Vault",
        unlockMethods: [],
        capabilities: bridgeCaps,
      }),
    });
    await flushPromises();

    expect(wrapper.text()).toContain("This site");
    wrapper.unmount();
  });
});
