import { DeviceType } from "../src/core/api/client";
import { BackendManager } from "../src/core/backend/manager";
import {
  getNativeHostName,
  NativeBridgeBackend,
  NativeBridgeError,
} from "../src/core/backend/native-bridge";
import { BackendError, StandaloneBackend } from "../src/core/backend/standalone";
import type { MatchSummary } from "../src/core/backend/types";
import {
  createMessageRouter,
  type ApplyFillMessage,
  type ShowSavePromptMessage,
  type TabsAdapter,
} from "../src/core/messaging/protocol";
import { PendingSaveStore } from "../src/core/messaging/pending-save";
import {
  AUTO_LOCK_ALARM_NAME,
  SessionStore,
  SettingsStore,
  shouldLockOnIdleState,
  type AlarmScheduler,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { SnapshotStore, type KeyValueStorage } from "../src/core/storage/snapshot";

const CLIPBOARD_CLEAR_ALARM_NAME = "govault.clipboardClear";
const MENU_ROOT_ID = "govault-root";
const MENU_FILL_PREFIX = "govault-fill:";
const MENU_COPY_USER_PREFIX = "govault-copy-user:";
const MENU_COPY_PASS_PREFIX = "govault-copy-pass:";
const MENU_COPY_TOTP_PREFIX = "govault-copy-totp:";
const MENU_LOCK_ID = "govault-lock";
const MENU_MAX_ITEMS = 10;
const BADGE_COLOR = "#175ddc";

interface OffscreenApi {
  createDocument(options: {
    url: string;
    reasons: string[];
    justification: string;
  }): Promise<void>;
  closeDocument(): Promise<void>;
  hasDocument?: () => Promise<boolean>;
}

function getOffscreenApi(): OffscreenApi | null {
  const api = (globalThis as { chrome?: { offscreen?: OffscreenApi } }).chrome?.offscreen;
  return api ?? null;
}

function formatMenuItemTitle(match: MatchSummary): string {
  return match.username ? `${match.name} (${match.username})` : match.name;
}

export default defineBackground(() => {
  const isFirefox = import.meta.env.BROWSER === "firefox";
  const deviceType = isFirefox ? DeviceType.FirefoxExtension : DeviceType.ChromeExtension;

  const localStorage: KeyValueStorage = {
    get: (keys) => browser.storage.local.get(keys),
    set: (items) => browser.storage.local.set(items),
    remove: (keys) => browser.storage.local.remove(keys),
  };

  const rawSession = browser.storage.session as typeof browser.storage.session & {
    setAccessLevel?: SessionStorageAdapter["setAccessLevel"];
  };
  const sessionStorage: SessionStorageAdapter = {
    get: (keys) => rawSession.get(keys),
    set: (items) => rawSession.set(items),
    remove: (keys) => rawSession.remove(keys),
    ...(typeof rawSession.setAccessLevel === "function"
      ? { setAccessLevel: (options) => rawSession.setAccessLevel!(options) }
      : {}),
  };

  const alarms: AlarmScheduler = {
    create: (name, info) => browser.alarms.create(name, info),
    clear: (name) => browser.alarms.clear(name),
  };

  const tabs: TabsAdapter = {
    get: (tabId) => browser.tabs.get(tabId),
    sendMessage: (tabId, message, options) => browser.tabs.sendMessage(tabId, message, options),
  };

  const snapshotStore = new SnapshotStore(localStorage);
  const sessionStore = new SessionStore(sessionStorage);
  const settingsStore = new SettingsStore(localStorage);
  const pendingSaves = new PendingSaveStore();

  void sessionStore.configureAccessLevel();

  const standalone = new StandaloneBackend({
    snapshotStore,
    sessionStore,
    settingsStore,
    localStorage,
    deviceType,
    alarms,
    onLock: () => {
      pendingSaves.clearAll();
      void notifyStateChange().catch(() => {});
    },
  });

  const nativeBridge = new NativeBridgeBackend({
    connectNative: (hostName) => browser.runtime.connectNative(hostName),
    localStorage,
    hostName: getNativeHostName(import.meta.env.MODE === "development"),
    defaultLabel: isFirefox ? "Firefox" : "Chrome",
  });

  const backendManager = new BackendManager({
    standalone,
    nativeBridge,
    settingsStore,
  });

  let clipboardChain: Promise<void> = Promise.resolve();

  function writeClipboard(text: string): Promise<void> {
    const task = clipboardChain
      .catch(() => {})
      .then(async () => {
        if (isFirefox) {
          await navigator.clipboard.writeText(text);
          return;
        }

        const offscreen = getOffscreenApi();
        if (!offscreen) {
          return;
        }

        const url = browser.runtime.getURL(
          "/offscreen.html" as Parameters<typeof browser.runtime.getURL>[0],
        );
        const alreadyOpen = (await offscreen.hasDocument?.()) ?? false;
        if (!alreadyOpen) {
          await offscreen.createDocument({
            url,
            reasons: ["CLIPBOARD"],
            justification: "Copy or clear vault credentials in the clipboard.",
          });
        }

        try {
          const response = (await browser.runtime.sendMessage({
            type: "offscreen/clipboard-write",
            text,
          })) as { ok?: boolean; error?: string } | undefined;
          if (!response?.ok) {
            throw new Error(response?.error || "Clipboard write failed.");
          }
        } finally {
          try {
            await offscreen.closeDocument();
          } catch {
            // Ignore if already closed.
          }
        }
      });

    clipboardChain = task.catch(() => {});
    return task;
  }

  async function scheduleClipboardClear(): Promise<boolean> {
    await browser.alarms.clear(CLIPBOARD_CLEAR_ALARM_NAME);
    const settings = await settingsStore.load();
    if (settings.clipboardClearDelaySeconds <= 0) {
      return false;
    }
    await browser.alarms.create(CLIPBOARD_CLEAR_ALARM_NAME, {
      when: Date.now() + settings.clipboardClearDelaySeconds * 1000,
    });
    return true;
  }

  async function copySecretToClipboard(text: string): Promise<void> {
    await writeClipboard(text);
    await scheduleClipboardClear();
  }

  async function fillMatchInTab(tabId: number, url: string, match: MatchSummary): Promise<void> {
    const selection = { url, id: match.id, revision: match.revision };
    const secret = await backendManager.getLoginSecret(selection);
    const fillMessage: ApplyFillMessage = {
      type: "content/apply-fill",
      expectedUrl: url,
      username: secret.username,
      password: secret.password,
    };
    const fillResponse = (await browser.tabs.sendMessage(tabId, fillMessage, {
      frameId: 0,
    })) as { filled?: unknown } | undefined;
    const filled =
      typeof fillResponse === "object" &&
      fillResponse !== null &&
      typeof fillResponse.filled === "boolean"
        ? fillResponse.filled
        : true;
    if (!filled) {
      return;
    }

    const settings = await settingsStore.load();
    if (settings.copyTotpOnAutofill && match.hasTotp) {
      try {
        const totp = await backendManager.getTotp(selection);
        await copySecretToClipboard(totp.code);
      } catch (err) {
        const isNoTotp =
          (err instanceof BackendError && err.code === "NO_TOTP") ||
          (err instanceof NativeBridgeError && err.code === "unavailable");
        if (!isNoTotp) {
          throw err;
        }
      }
    }
  }

  async function getActiveTab(): Promise<{ id: number; url: string } | null> {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !tab.url) {
      return null;
    }
    return { id: tab.id, url: tab.url };
  }

  async function updateBadge(tabId: number | undefined, count: number): Promise<void> {
    const text = count > 0 ? String(count) : "";
    try {
      if (tabId !== undefined) {
        await browser.action.setBadgeText({ tabId, text });
        if (count > 0) {
          await browser.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLOR });
        }
      } else {
        await browser.action.setBadgeText({ text });
      }
    } catch {
      // Tab may have closed before badge update completed.
    }
  }

  let menuRefreshChain: Promise<void> = Promise.resolve();

  function refreshActiveTabUi(): Promise<void> {
    menuRefreshChain = menuRefreshChain
      .then(async () => {
        const status = await backendManager.getStatus();
        const activeTab = await getActiveTab();
        const matches =
          status.state === "unlocked" && activeTab
            ? await backendManager.listMatches(activeTab.url)
            : [];

        if (status.state !== "unlocked") {
          await updateBadge(undefined, 0);
        }
        if (activeTab) {
          await updateBadge(activeTab.id, matches.length);
        }

        await browser.contextMenus.removeAll();
        browser.contextMenus.create({
          id: MENU_ROOT_ID,
          title: "GoVault",
          contexts: ["page", "editable"],
        });

        if (status.state !== "unlocked") {
          let title = "Vault is locked";
          if (status.mode === "native-bridge") {
            if (status.state === "disconnected") {
              title = "GoVault Desktop not connected";
            } else if (status.state === "signed_out") {
              title = "Pair with GoVault Desktop";
            } else if (status.state === "account_changed") {
              title = "Desktop account changed";
            }
          } else if (status.state === "signed_out") {
            title = "Sign in to GoVault";
          }
          browser.contextMenus.create({
            id: "govault-locked-info",
            parentId: MENU_ROOT_ID,
            title,
            contexts: ["page", "editable"],
            enabled: false,
          });
          return;
        }

        const visibleMatches = matches.slice(0, MENU_MAX_ITEMS);
        const fillableMatches = visibleMatches.filter((match) => !match.reprompt);
        if (visibleMatches.length > 0) {
          for (const match of fillableMatches) {
            browser.contextMenus.create({
              id: `${MENU_FILL_PREFIX}${match.id}`,
              parentId: MENU_ROOT_ID,
              title: `Fill ${formatMenuItemTitle(match)}`,
              contexts: ["page", "editable"],
            });
          }

          const top = fillableMatches[0] ?? visibleMatches[0]!;
          const hasCopyItems = Boolean(top.username) || !top.reprompt;
          if (fillableMatches.length > 0 && hasCopyItems) {
            browser.contextMenus.create({
              id: "govault-sep-copy",
              parentId: MENU_ROOT_ID,
              type: "separator",
              contexts: ["page", "editable"],
            });
          }

          if (top.username) {
            browser.contextMenus.create({
              id: `${MENU_COPY_USER_PREFIX}${top.id}`,
              parentId: MENU_ROOT_ID,
              title: `Copy username (${top.name})`,
              contexts: ["page", "editable"],
            });
          }
          if (!top.reprompt) {
            browser.contextMenus.create({
              id: `${MENU_COPY_PASS_PREFIX}${top.id}`,
              parentId: MENU_ROOT_ID,
              title: `Copy password (${top.name})`,
              contexts: ["page", "editable"],
            });
            if (top.hasTotp) {
              browser.contextMenus.create({
                id: `${MENU_COPY_TOTP_PREFIX}${top.id}`,
                parentId: MENU_ROOT_ID,
                title: `Copy TOTP code (${top.name})`,
                contexts: ["page", "editable"],
              });
            }
          } else if (fillableMatches.length === 0) {
            browser.contextMenus.create({
              id: "govault-reprompt-info",
              parentId: MENU_ROOT_ID,
              title: "Open GoVault to verify master password",
              contexts: ["page", "editable"],
              enabled: false,
            });
          }
        } else {
          browser.contextMenus.create({
            id: "govault-no-matches",
            parentId: MENU_ROOT_ID,
            title: "No matching logins for this site",
            contexts: ["page", "editable"],
            enabled: false,
          });
        }

        if (status.capabilities.canLockLocally) {
          browser.contextMenus.create({
            id: "govault-sep-lock",
            parentId: MENU_ROOT_ID,
            type: "separator",
            contexts: ["page", "editable"],
          });
          browser.contextMenus.create({
            id: MENU_LOCK_ID,
            parentId: MENU_ROOT_ID,
            title: "Lock vault",
            contexts: ["page", "editable"],
          });
        }
      })
      .catch(() => {});

    return menuRefreshChain;
  }

  async function notifyStateChange(): Promise<void> {
    const status = await backendManager.getStatus();
    void browser.runtime
      .sendMessage({ type: "vault/status-changed", status })
      .catch(() => {});
    await refreshActiveTabUi();
  }

  const handleMessage = createMessageRouter({
    runtimeId: browser.runtime.id,
    extensionUrlPrefix: browser.runtime.getURL(""),
    backendManager,
    tabs,
    pendingSaves,
    onStateChange: () => notifyStateChange(),
    onClipboardCopy: (text) => copySecretToClipboard(text),
    onScheduleClipboardClear: () => scheduleClipboardClear(),
  });

  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const msgType =
      typeof message === "object" && message !== null
        ? (message as Record<string, unknown>).type
        : undefined;
    if (msgType === "offscreen/clipboard-write" || msgType === "vault/status-changed") {
      return;
    }
    void handleMessage(message, sender).then(sendResponse);
    return true;
  });

  browser.commands.onCommand.addListener((command) => {
    if (command !== "autofill_login") {
      return;
    }
    void (async () => {
      const status = await backendManager.getStatus();
      if (status.state !== "unlocked") {
        return;
      }
      const activeTab = await getActiveTab();
      if (!activeTab) {
        return;
      }
      const matches = await backendManager.listMatches(activeTab.url);
      const top = matches.find((item) => !item.reprompt);
      if (!top) {
        return;
      }
      await fillMatchInTab(activeTab.id, activeTab.url, top);
    })().catch(() => {});
  });

  browser.contextMenus.onClicked.addListener((info, tab) => {
    const menuId = typeof info.menuItemId === "string" ? info.menuItemId : "";
    if (!menuId) {
      return;
    }

    void (async () => {
      if (menuId === MENU_LOCK_ID) {
        if ((await backendManager.getMode()) === "standalone") {
          await standalone.lock();
          await notifyStateChange();
        }
        return;
      }

      const tabId = tab?.id;
      const tabUrl = tab?.url;
      if (tabId === undefined || !tabUrl) {
        return;
      }

      const matches = await backendManager.listMatches(tabUrl);

      if (menuId.startsWith(MENU_FILL_PREFIX)) {
        const id = menuId.slice(MENU_FILL_PREFIX.length);
        const match = matches.find((item) => item.id === id);
        if (match && !match.reprompt) {
          await fillMatchInTab(tabId, tabUrl, match);
        }
        return;
      }

      if (menuId.startsWith(MENU_COPY_USER_PREFIX)) {
        const id = menuId.slice(MENU_COPY_USER_PREFIX.length);
        const match = matches.find((item) => item.id === id);
        if (match?.username) {
          await copySecretToClipboard(match.username);
        }
        return;
      }

      if (menuId.startsWith(MENU_COPY_PASS_PREFIX)) {
        const id = menuId.slice(MENU_COPY_PASS_PREFIX.length);
        const match = matches.find((item) => item.id === id);
        if (match && !match.reprompt) {
          const secret = await backendManager.getLoginSecret({
            url: tabUrl,
            id: match.id,
            revision: match.revision,
          });
          if (secret.password) {
            await copySecretToClipboard(secret.password);
          }
        }
        return;
      }

      if (menuId.startsWith(MENU_COPY_TOTP_PREFIX)) {
        const id = menuId.slice(MENU_COPY_TOTP_PREFIX.length);
        const match = matches.find((item) => item.id === id);
        if (match && !match.reprompt) {
          const totp = await backendManager.getTotp({
            url: tabUrl,
            id: match.id,
            revision: match.revision,
          });
          await copySecretToClipboard(totp.code);
        }
      }
    })().catch(() => {});
  });

  browser.tabs.onActivated.addListener(() => {
    void refreshActiveTabUi();
  });

  browser.tabs.onRemoved.addListener((tabId) => {
    pendingSaves.deleteTab(tabId);
  });

  browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (tab.active && (changeInfo.url !== undefined || changeInfo.status === "complete")) {
      void refreshActiveTabUi();
    }
    if (
      changeInfo.status === "complete" &&
      pendingSaves.has(tabId) &&
      typeof tab.url === "string"
    ) {
      const prompt = pendingSaves.getForTab(tabId, tab.url);
      if (prompt) {
        const message: ShowSavePromptMessage = {
          type: "content/show-save-prompt",
          prompt,
        };
        void browser.tabs.sendMessage(tabId, message, { frameId: 0 }).catch(() => {});
      }
    }
  });

  browser.windows.onFocusChanged.addListener((windowId) => {
    if (windowId !== browser.windows.WINDOW_ID_NONE) {
      void refreshActiveTabUi();
    }
  });

  browser.runtime.onInstalled.addListener(() => {
    void refreshActiveTabUi();
  });

  browser.runtime.onStartup.addListener(() => {
    void refreshActiveTabUi();
  });

  browser.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === AUTO_LOCK_ALARM_NAME) {
      void (async () => {
        if ((await backendManager.getMode()) === "standalone") {
          await standalone.lock();
          await notifyStateChange();
        }
      })();
    } else if (alarm.name === CLIPBOARD_CLEAR_ALARM_NAME) {
      void writeClipboard("").catch(() => {});
    }
  });

  browser.idle.onStateChanged.addListener((state) => {
    void (async () => {
      const settings = await settingsStore.load();
      if (settings.backendMode === "standalone" && shouldLockOnIdleState(state, settings)) {
        await standalone.lock();
        await notifyStateChange();
      }
    })();
  });
});
