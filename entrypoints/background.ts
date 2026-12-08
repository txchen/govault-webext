import { DeviceType } from "../src/core/api/client";
import { StandaloneBackend } from "../src/core/backend/standalone";
import { createMessageRouter, type TabsAdapter } from "../src/core/messaging/protocol";
import {
  AUTO_LOCK_ALARM_NAME,
  SessionStore,
  SettingsStore,
  shouldLockOnIdleState,
  type AlarmScheduler,
  type SessionStorageAdapter,
} from "../src/core/session/session";
import { SnapshotStore, type KeyValueStorage } from "../src/core/storage/snapshot";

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

  void sessionStore.configureAccessLevel();

  const backend = new StandaloneBackend({
    snapshotStore,
    sessionStore,
    settingsStore,
    localStorage,
    deviceType,
    alarms,
  });

  const handleMessage = createMessageRouter({
    runtimeId: browser.runtime.id,
    extensionUrlPrefix: browser.runtime.getURL(""),
    backend,
    tabs,
  });

  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    void handleMessage(message, sender).then(sendResponse);
    return true;
  });

  browser.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === AUTO_LOCK_ALARM_NAME) {
      void backend.lock();
    }
  });

  browser.idle.onStateChanged.addListener((state) => {
    void (async () => {
      const settings = await settingsStore.load();
      if (shouldLockOnIdleState(state, settings)) {
        await backend.lock();
      }
    })();
  });
});
