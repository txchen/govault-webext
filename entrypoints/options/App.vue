<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import {
  ArrowRightLeft,
  Cloud,
  Keyboard,
  Link2,
  Loader2,
  Lock,
  LogOut,
  Monitor,
  Plus,
  RefreshCw,
  Unlink,
  X,
} from "lucide-vue-next";
import { Separator, SwitchRoot, SwitchThumb } from "reka-ui";
import { generatePairingCode } from "../../src/core/backend/native-bridge";
import {
  MAX_ACCOUNTS,
  type BackendMode,
  type BackendStatus,
} from "../../src/core/backend/types";
import { normalizeBlockedDomain } from "../../src/core/session/blocked-domains";
import type { AutoLockTimeout, UserSettings } from "../../src/core/session/session";
import type { UriMatchMode } from "../../src/core/uri/match";
import BrandEmblem from "../../src/ui/BrandEmblem.vue";
import {
  formatServerHost,
  hasNativeMessagingPermission,
  needsNativeMessagingReload,
  reloadExtension,
  requestNativeMessagingPermission,
  sendRequest,
  subscribeStatusChanged,
} from "../../src/ui/runtime";

const status = ref<BackendStatus | null>(null);
const settings = ref<UserSettings>({
  backendMode: "standalone",
  autoLockTimeout: 15,
  lockOnIdle: true,
  defaultUriMatch: 0,
  inlineAutofillEnabled: true,
  savePromptEnabled: true,
  passkeysEnabled: true,
  copyTotpOnAutofill: false,
  clipboardClearDelaySeconds: 30,
  blockedDomains: [],
});

const blockedDomainInput = ref("");

const loading = ref(true);
const syncing = ref(false);
const saving = ref(false);
const switchingMode = ref(false);
const bridgeBusy = ref(false);
const pairingCode = ref<string | null>(null);
const switchingKey = ref<string | null>(null);
const removingKey = ref<string | null>(null);
const message = ref<{ kind: "error" | "info"; text: string } | null>(null);

const autoLockOptions: ReadonlyArray<{ label: string; value: AutoLockTimeout }> = [
  { label: "1 minute", value: 1 },
  { label: "5 minutes", value: 5 },
  { label: "15 minutes", value: 15 },
  { label: "1 hour", value: 60 },
  { label: "On browser restart", value: "browser_restart" },
  { label: "Never", value: "never" },
];

const uriMatchOptions: ReadonlyArray<{ label: string; value: UriMatchMode }> = [
  { label: "Base domain", value: 0 },
  { label: "Host", value: 1 },
  { label: "Starts with", value: 2 },
  { label: "Exact", value: 3 },
  { label: "Regular expression", value: 4 },
  { label: "Never", value: 5 },
];

const clipboardDelayOptions: ReadonlyArray<{ label: string; value: number }> = [
  { label: "10 seconds", value: 10 },
  { label: "30 seconds", value: 30 },
  { label: "60 seconds", value: 60 },
  { label: "Never", value: 0 },
];

const isNativeBridge = computed(() => settings.value.backendMode === "native-bridge");

const formattedPairingCode = computed(() => {
  const code = pairingCode.value;
  if (!code || code.length !== 6) {
    return code ?? "";
  }
  return `${code.slice(0, 3)} ${code.slice(3)}`;
});

const statusLabel = computed(() => {
  switch (status.value?.state) {
    case "unlocked":
      return "Unlocked";
    case "locked":
      return "Locked";
    case "disconnected":
      return "Disconnected";
    case "account_changed":
      return "Account changed";
    default:
      return isNativeBridge.value ? "Not paired" : "Signed out";
  }
});

const serverHost = computed(() => formatServerHost(status.value?.serverUrl));
const accounts = computed(() => status.value?.accounts ?? []);

const formattedLastSync = computed(() => {
  const raw = status.value?.lastSyncAt;
  if (!raw) {
    return "Never";
  }
  const date = new Date(raw);
  return Number.isNaN(date.getTime()) ? raw : date.toLocaleString();
});

async function loadAll() {
  loading.value = true;
  message.value = null;
  try {
    const [nextStatus, nextSettings] = await Promise.all([
      sendRequest({ type: "vault/status" }),
      sendRequest({ type: "settings/get" }),
    ]);
    status.value = nextStatus;
    settings.value = nextSettings;
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not load settings.",
    };
  } finally {
    loading.value = false;
  }
}

async function updateSetting(patch: Partial<UserSettings>) {
  saving.value = true;
  message.value = null;
  try {
    settings.value = await sendRequest({ type: "settings/update", patch });
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not save setting.",
    };
  } finally {
    saving.value = false;
  }
}

function onAutoLockChange(event: Event) {
  const raw = (event.target as HTMLSelectElement).value;
  const parsed: AutoLockTimeout =
    raw === "browser_restart" || raw === "never"
      ? raw
      : (Number(raw) as AutoLockTimeout);
  void updateSetting({ autoLockTimeout: parsed });
}

function onUriMatchChange(event: Event) {
  const value = Number((event.target as HTMLSelectElement).value) as UriMatchMode;
  void updateSetting({ defaultUriMatch: value });
}

function onClipboardDelayChange(event: Event) {
  const value = Number((event.target as HTMLSelectElement).value);
  void updateSetting({ clipboardClearDelaySeconds: value });
}

async function addBlockedDomain() {
  const normalized = normalizeBlockedDomain(blockedDomainInput.value);
  if (!normalized) {
    message.value = { kind: "error", text: "Enter a valid domain, such as example.com." };
    return;
  }
  blockedDomainInput.value = "";
  if (settings.value.blockedDomains.includes(normalized)) {
    return;
  }
  await updateSetting({
    blockedDomains: [...settings.value.blockedDomains, normalized],
  });
}

async function removeBlockedDomain(domain: string) {
  await updateSetting({
    blockedDomains: settings.value.blockedDomains.filter((d) => d !== domain),
  });
}

async function syncVault() {
  syncing.value = true;
  message.value = null;
  try {
    status.value = await sendRequest({ type: "vault/sync" });
    message.value = { kind: "info", text: "Vault synced." };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Sync failed.",
    };
  } finally {
    syncing.value = false;
  }
}

async function lockVault() {
  message.value = null;
  try {
    status.value = await sendRequest({ type: "vault/lock" });
    message.value = { kind: "info", text: "Vault locked." };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not lock vault.",
    };
  }
}

async function switchAccount(accountKey: string) {
  switchingKey.value = accountKey;
  message.value = null;
  try {
    status.value = await sendRequest({ type: "vault/switch-account", accountKey });
    message.value = { kind: "info", text: "Switched account. Vault is now locked." };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not switch account.",
    };
  } finally {
    switchingKey.value = null;
  }
}

async function removeAccount(accountKey: string) {
  removingKey.value = accountKey;
  message.value = null;
  try {
    status.value = await sendRequest({ type: "vault/remove-account", accountKey });
    message.value = { kind: "info", text: "Account removed." };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not remove account.",
    };
  } finally {
    removingKey.value = null;
  }
}

async function selectMode(mode: BackendMode) {
  if (settings.value.backendMode === mode || switchingMode.value) {
    return;
  }
  switchingMode.value = true;
  message.value = null;
  try {
    let hadNativePermission = false;
    if (mode === "native-bridge") {
      hadNativePermission = await hasNativeMessagingPermission();
      const granted = await requestNativeMessagingPermission();
      if (!granted) {
        message.value = {
          kind: "error",
          text: "Native messaging permission is required to connect to GoVault Desktop.",
        };
        return;
      }
    }
    status.value = await sendRequest({ type: "bridge/set-mode", mode });
    settings.value = { ...settings.value, backendMode: mode };
    if (mode === "native-bridge" && !hadNativePermission && needsNativeMessagingReload()) {
      // Chrome MV3 does not expose runtime.connectNative in already-running contexts after the
      // first optional_permissions grant until the extension reloads.
      reloadExtension();
      return;
    }
    message.value = {
      kind: "info",
      text:
        mode === "native-bridge"
          ? "Switched to GoVault Desktop mode."
          : "Switched to Standalone mode.",
    };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not change connection mode.",
    };
  } finally {
    switchingMode.value = false;
  }
}

async function refreshBridgeStatus() {
  bridgeBusy.value = true;
  message.value = null;
  try {
    status.value = await sendRequest({ type: "vault/status" });
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not check GoVault Desktop status.",
    };
  } finally {
    bridgeBusy.value = false;
  }
}

async function pairDesktop() {
  bridgeBusy.value = true;
  message.value = null;
  const code = generatePairingCode();
  pairingCode.value = code;
  try {
    status.value = await sendRequest({ type: "bridge/pair", code });
    message.value = { kind: "info", text: "Paired with GoVault Desktop." };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Pairing with GoVault Desktop failed.",
    };
  } finally {
    pairingCode.value = null;
    bridgeBusy.value = false;
  }
}

async function unpairDesktop() {
  bridgeBusy.value = true;
  message.value = null;
  try {
    status.value = await sendRequest({ type: "bridge/unpair" });
    message.value = { kind: "info", text: "Unpaired from GoVault Desktop." };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not unpair from GoVault Desktop.",
    };
  } finally {
    bridgeBusy.value = false;
  }
}

async function signOut() {
  message.value = null;
  try {
    status.value = await sendRequest({ type: "vault/logout" });
    message.value = { kind: "info", text: "Signed out." };
  } catch (err) {
    message.value = {
      kind: "error",
      text: err instanceof Error ? err.message : "Could not sign out.",
    };
  }
}

let unsubscribeStatus: (() => void) | null = null;

onMounted(() => {
  unsubscribeStatus = subscribeStatusChanged((next) => {
    status.value = next;
  });
  void loadAll();
});

onUnmounted(() => {
  unsubscribeStatus?.();
  unsubscribeStatus = null;
});
</script>

<template>
  <main class="min-h-screen bg-[var(--gv-canvas)] px-4 py-7 text-[var(--gv-fg)]">
    <div class="mx-auto flex max-w-xl flex-col gap-5">
      <header class="flex items-center justify-between gap-3">
        <div class="flex items-center gap-2.5">
          <BrandEmblem :size="30" />
          <div>
            <h1 class="text-base font-semibold tracking-tight text-[var(--gv-fg)]">
              GoVault Settings
            </h1>
            <p class="text-xs text-[var(--gv-fg2)]">
              Configure security, autofill, and clipboard behavior.
            </p>
          </div>
        </div>
        <Loader2 v-if="saving" :size="15" class="animate-spin text-[var(--gv-fg3)]" />
      </header>

      <div
        v-if="message"
        :role="message.kind === 'error' ? 'alert' : 'status'"
        class="rounded-lg px-3 py-2 text-xs"
        :class="
          message.kind === 'error'
            ? 'bg-[var(--gv-danger-soft)] text-[var(--gv-danger)]'
            : 'bg-[var(--gv-success-soft)] text-[var(--gv-success)]'
        "
      >
        {{ message.text }}
      </div>

      <div v-if="loading" class="flex justify-center py-12 text-[var(--gv-fg2)]">
        <Loader2 :size="20" class="animate-spin" />
      </div>

      <template v-else>
        <section
          class="overflow-hidden rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)]"
        >
          <div class="px-4 py-2.5">
            <h2 class="text-xs font-semibold uppercase tracking-wide text-[var(--gv-fg2)]">
              Connection Mode
            </h2>
          </div>
          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />
          <div class="grid grid-cols-2 gap-2.5 p-3">
            <button
              type="button"
              class="flex flex-col items-start gap-1 rounded-lg border p-3 text-left transition-colors"
              :class="
                !isNativeBridge
                  ? 'border-[var(--gv-accent)] bg-[var(--gv-accent-soft)]/50'
                  : 'border-[var(--gv-line)] bg-[var(--gv-panel)] hover:bg-[var(--gv-fill)]'
              "
              :disabled="switchingMode"
              @click="selectMode('standalone')"
            >
              <div class="flex items-center gap-1.5 text-[13px] font-medium text-[var(--gv-fg)]">
                <Cloud :size="14" class="text-[var(--gv-accent)]" />
                <span>Standalone</span>
              </div>
              <p class="text-[11.5px] leading-snug text-[var(--gv-fg2)]">
                Connect directly to Bitwarden or Vaultwarden in the browser.
              </p>
            </button>

            <button
              type="button"
              class="flex flex-col items-start gap-1 rounded-lg border p-3 text-left transition-colors"
              :class="
                isNativeBridge
                  ? 'border-[var(--gv-accent)] bg-[var(--gv-accent-soft)]/50'
                  : 'border-[var(--gv-line)] bg-[var(--gv-panel)] hover:bg-[var(--gv-fill)]'
              "
              :disabled="switchingMode"
              @click="selectMode('native-bridge')"
            >
              <div class="flex items-center gap-1.5 text-[13px] font-medium text-[var(--gv-fg)]">
                <Monitor :size="14" class="text-[var(--gv-accent)]" />
                <span>GoVault Desktop</span>
              </div>
              <p class="text-[11.5px] leading-snug text-[var(--gv-fg2)]">
                Delegate vault and unlock prompts to GoVault Desktop over Native Bridge.
              </p>
            </button>
          </div>
        </section>

        <section
          v-if="isNativeBridge"
          class="overflow-hidden rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)]"
        >
          <div class="flex items-center justify-between px-4 py-3">
            <div>
              <h2 class="text-xs font-semibold uppercase tracking-wide text-[var(--gv-fg2)]">
                GoVault Desktop Bridge
              </h2>
              <p class="mt-0.5 text-sm font-medium text-[var(--gv-fg)]">
                {{ status?.accountLabel || (status?.state === "signed_out" ? "Not paired" : "GoVault Desktop") }}
              </p>
              <p class="text-xs text-[var(--gv-fg2)]">
                <template v-if="status?.state === 'disconnected'">
                  Open GoVault Desktop and enable Browser Integration in Settings.
                </template>
                <template v-else-if="status?.state === 'account_changed'">
                  GoVault Desktop switched accounts. Re-pair to connect to the active account.
                </template>
                <template v-else-if="status?.state === 'signed_out'">
                  Open Pair browser in GoVault Desktop Settings, then click Pair.
                </template>
                <template v-else-if="status?.state === 'locked'">
                  Connected. Unlock GoVault Desktop to autofill logins.
                </template>
                <template v-else>
                  Connected and ready to autofill from GoVault Desktop.
                </template>
              </p>
            </div>
            <span
              class="shrink-0 rounded-full px-2.5 py-0.5 text-[11px] font-medium"
              :class="
                status?.state === 'unlocked'
                  ? 'bg-[var(--gv-success-soft)] text-[var(--gv-success)]'
                  : status?.state === 'account_changed'
                    ? 'bg-[var(--gv-danger-soft)] text-[var(--gv-danger)]'
                    : 'bg-[var(--gv-inset)] text-[var(--gv-fg2)]'
              "
            >
              {{ statusLabel }}
            </span>
          </div>

          <div
            v-if="pairingCode"
            class="mx-4 mb-3 rounded-lg border border-[var(--gv-line)] bg-[var(--gv-panel)] px-3.5 py-2.5"
          >
            <div class="text-xs font-medium text-[var(--gv-fg2)]">
              Compare this code with GoVault Desktop and approve:
            </div>
            <div class="gv-mono mt-1 text-lg font-semibold tracking-widest text-[var(--gv-fg)]">
              {{ formattedPairingCode }}
            </div>
          </div>

          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />
          <div class="flex flex-wrap items-center gap-2 bg-[var(--gv-panel)] px-4 py-2.5">
            <button
              v-if="status?.state === 'signed_out'"
              type="button"
              class="gv-btn-primary"
              :disabled="bridgeBusy"
              @click="pairDesktop"
            >
              <Loader2 v-if="bridgeBusy && pairingCode" :size="13" class="animate-spin" />
              <Link2 v-else :size="13" />
              <span>Pair with GoVault Desktop</span>
            </button>
            <button
              v-else
              type="button"
              class="gv-btn-secondary"
              :disabled="bridgeBusy"
              @click="pairDesktop"
            >
              <Loader2 v-if="bridgeBusy && pairingCode" :size="13" class="animate-spin" />
              <Link2 v-else :size="13" />
              <span>Re-pair</span>
            </button>

            <button
              type="button"
              class="gv-btn-secondary"
              :disabled="bridgeBusy"
              @click="refreshBridgeStatus"
            >
              <RefreshCw :size="13" :class="{ 'animate-spin': bridgeBusy && !pairingCode }" />
              <span>Refresh</span>
            </button>

            <button
              v-if="status && status.state !== 'signed_out'"
              type="button"
              class="gv-btn-ghost ml-auto text-[var(--gv-danger)]"
              :disabled="bridgeBusy"
              @click="unpairDesktop"
            >
              <Unlink :size="13" />
              <span>Unpair</span>
            </button>
          </div>
        </section>

        <section
          v-if="!isNativeBridge"
          class="overflow-hidden rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)]"
        >
          <div class="flex items-center justify-between px-4 py-3">
            <div>
              <h2 class="text-xs font-semibold uppercase tracking-wide text-[var(--gv-fg2)]">
                {{ accounts.length > 0 ? `Accounts (${accounts.length} / ${MAX_ACCOUNTS})` : "Account" }}
              </h2>
              <p class="mt-0.5 text-sm font-medium text-[var(--gv-fg)]">
                {{ status?.accountLabel || status?.email || "Not signed in" }}
              </p>
              <p v-if="serverHost" class="text-xs text-[var(--gv-fg2)]">
                {{ serverHost }} · Last synced {{ formattedLastSync }}
              </p>
            </div>
            <span
              class="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
              :class="
                status?.state === 'unlocked'
                  ? 'bg-[var(--gv-success-soft)] text-[var(--gv-success)]'
                  : 'bg-[var(--gv-inset)] text-[var(--gv-fg2)]'
              "
            >
              {{ statusLabel }}
            </span>
          </div>

          <template v-if="status && status.state !== 'signed_out'">
            <template v-if="status.state === 'unlocked' || accounts.length === 0">
              <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />
              <div class="flex flex-wrap items-center gap-2 bg-[var(--gv-panel)] px-4 py-2.5">
                <button
                  v-if="status.state === 'unlocked'"
                  type="button"
                  class="gv-btn-secondary"
                  :disabled="syncing"
                  @click="syncVault"
                >
                  <RefreshCw :size="13" :class="{ 'animate-spin': syncing }" />
                  <span>{{ syncing ? "Syncing..." : "Sync now" }}</span>
                </button>
                <button
                  v-if="status.state === 'unlocked'"
                  type="button"
                  class="gv-btn-secondary"
                  @click="lockVault"
                >
                  <Lock :size="13" />
                  <span>Lock vault</span>
                </button>
                <button
                  v-if="accounts.length === 0"
                  type="button"
                  class="gv-btn-ghost ml-auto text-[var(--gv-danger)]"
                  @click="signOut"
                >
                  <LogOut :size="13" />
                  <span>Sign out</span>
                </button>
              </div>
            </template>

            <template v-if="accounts.length > 0">
              <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />
              <ul class="divide-y divide-[var(--gv-line-soft)]">
                <li
                  v-for="account in accounts"
                  :key="account.key"
                  class="flex items-center justify-between gap-3 px-4 py-2.5"
                >
                  <div class="flex min-w-0 items-center gap-2">
                    <span class="truncate text-[13px] font-medium text-[var(--gv-fg)]" :title="account.label">
                      {{ account.label }}
                    </span>
                    <span
                      v-if="account.active"
                      class="shrink-0 rounded-full bg-[var(--gv-accent-soft)] px-2 py-0.5 text-[10.5px] font-medium text-[var(--gv-accent)]"
                    >
                      Active
                    </span>
                  </div>

                  <div class="flex shrink-0 items-center gap-1.5">
                    <button
                      v-if="!account.active"
                      type="button"
                      class="gv-btn-secondary py-1 text-xs"
                      :disabled="switchingKey !== null || removingKey !== null"
                      @click="switchAccount(account.key)"
                    >
                      <ArrowRightLeft :size="12" />
                      <span>{{ switchingKey === account.key ? "Switching..." : "Switch" }}</span>
                    </button>
                    <button
                      type="button"
                      class="gv-btn-ghost text-[var(--gv-danger)]"
                      :disabled="switchingKey !== null || removingKey !== null"
                      @click="removeAccount(account.key)"
                    >
                      <LogOut :size="12" />
                      <span>{{ account.active ? "Sign out" : "Remove" }}</span>
                    </button>
                  </div>
                </li>
              </ul>
            </template>
          </template>
        </section>

        <section
          v-if="!isNativeBridge"
          class="overflow-hidden rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)]"
        >
          <div class="px-4 py-2.5">
            <h2 class="text-xs font-semibold uppercase tracking-wide text-[var(--gv-fg2)]">
              Security &amp; Auto-lock
            </h2>
          </div>
          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

          <div class="flex items-center justify-between gap-4 px-4 py-3">
            <div>
              <label for="opt-auto-lock" class="block text-[13px] font-medium text-[var(--gv-fg)]">
                Auto-lock timeout
              </label>
              <p class="text-xs text-[var(--gv-fg2)]">
                Lock the vault after a period of inactivity.
              </p>
            </div>
            <select
              id="opt-auto-lock"
              class="gv-input w-44 shrink-0"
              :value="String(settings.autoLockTimeout)"
              @change="onAutoLockChange"
            >
              <option v-for="opt in autoLockOptions" :key="String(opt.value)" :value="String(opt.value)">
                {{ opt.label }}
              </option>
            </select>
          </div>

          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

          <div class="flex items-center justify-between gap-4 px-4 py-3">
            <div>
              <div class="text-[13px] font-medium text-[var(--gv-fg)]">
                Lock on OS screen lock
              </div>
              <p class="text-xs text-[var(--gv-fg2)]">
                Lock the vault immediately when your computer locks.
              </p>
            </div>
            <SwitchRoot
              :model-value="settings.lockOnIdle"
              aria-label="Lock on OS screen lock"
              class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors data-[state=checked]:bg-[var(--gv-accent)] data-[state=unchecked]:bg-[var(--gv-fill-strong)]"
              @update:model-value="(val) => updateSetting({ lockOnIdle: val })"
            >
              <SwitchThumb
                class="block h-4 w-4 translate-x-0.5 rounded-full bg-white shadow-xs transition-transform data-[state=checked]:translate-x-[18px]"
              />
            </SwitchRoot>
          </div>
        </section>

        <section
          class="overflow-hidden rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)]"
        >
          <div class="px-4 py-2.5">
            <h2 class="text-xs font-semibold uppercase tracking-wide text-[var(--gv-fg2)]">
              Autofill &amp; Clipboard
            </h2>
          </div>
          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

          <div class="flex items-center justify-between gap-4 px-4 py-3">
            <div>
              <div class="text-[13px] font-medium text-[var(--gv-fg)]">
                Show inline autofill icon
              </div>
              <p class="text-xs text-[var(--gv-fg2)]">
                Show a GoVault button inside login fields to pick saved logins.
              </p>
            </div>
            <SwitchRoot
              :model-value="settings.inlineAutofillEnabled"
              aria-label="Show inline autofill icon"
              class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors data-[state=checked]:bg-[var(--gv-accent)] data-[state=unchecked]:bg-[var(--gv-fill-strong)]"
              @update:model-value="(val) => updateSetting({ inlineAutofillEnabled: val })"
            >
              <SwitchThumb
                class="block h-4 w-4 translate-x-0.5 rounded-full bg-white shadow-xs transition-transform data-[state=checked]:translate-x-[18px]"
              />
            </SwitchRoot>
          </div>

          <template v-if="!isNativeBridge">
            <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

            <div class="flex items-center justify-between gap-4 px-4 py-3">
              <div>
                <div class="text-[13px] font-medium text-[var(--gv-fg)]">
                  Prompt to save or update logins
                </div>
                <p class="text-xs text-[var(--gv-fg2)]">
                  Offer to save new or changed passwords after signing in.
                </p>
              </div>
              <SwitchRoot
                :model-value="settings.savePromptEnabled"
                aria-label="Prompt to save or update logins"
                class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors data-[state=checked]:bg-[var(--gv-accent)] data-[state=unchecked]:bg-[var(--gv-fill-strong)]"
                @update:model-value="(val) => updateSetting({ savePromptEnabled: val })"
              >
                <SwitchThumb
                  class="block h-4 w-4 translate-x-0.5 rounded-full bg-white shadow-xs transition-transform data-[state=checked]:translate-x-[18px]"
                />
              </SwitchRoot>
            </div>

            <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

            <div class="flex items-center justify-between gap-4 px-4 py-3">
              <div>
                <div class="text-[13px] font-medium text-[var(--gv-fg)]">
                  Use GoVault for passkeys
                </div>
                <p class="text-xs text-[var(--gv-fg2)]">
                  Save and sign in with passkeys in GoVault. Falls back to browser or device passkeys when unavailable.
                </p>
              </div>
              <SwitchRoot
                :model-value="settings.passkeysEnabled"
                aria-label="Use GoVault for passkeys"
                class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors data-[state=checked]:bg-[var(--gv-accent)] data-[state=unchecked]:bg-[var(--gv-fill-strong)]"
                @update:model-value="(val) => updateSetting({ passkeysEnabled: val })"
              >
                <SwitchThumb
                  class="block h-4 w-4 translate-x-0.5 rounded-full bg-white shadow-xs transition-transform data-[state=checked]:translate-x-[18px]"
                />
              </SwitchRoot>
            </div>

            <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

            <div class="flex items-center justify-between gap-4 px-4 py-3">
              <div>
                <label for="opt-uri-match" class="block text-[13px] font-medium text-[var(--gv-fg)]">
                  Default URI match mode
                </label>
                <p class="text-xs text-[var(--gv-fg2)]">
                  Controls how saved URLs match the current page.
                </p>
              </div>
              <select
                id="opt-uri-match"
                class="gv-input w-44 shrink-0"
                :value="String(settings.defaultUriMatch)"
                @change="onUriMatchChange"
              >
                <option v-for="opt in uriMatchOptions" :key="opt.value" :value="String(opt.value)">
                  {{ opt.label }}
                </option>
              </select>
            </div>
          </template>

          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

          <div class="flex items-center justify-between gap-4 px-4 py-3">
            <div>
              <div class="text-[13px] font-medium text-[var(--gv-fg)]">
                Copy TOTP automatically after autofill
              </div>
              <p class="text-xs text-[var(--gv-fg2)]">
                Copy the verification code to your clipboard when filling a login.
              </p>
            </div>
            <SwitchRoot
              :model-value="settings.copyTotpOnAutofill"
              aria-label="Copy TOTP automatically after autofill"
              class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors data-[state=checked]:bg-[var(--gv-accent)] data-[state=unchecked]:bg-[var(--gv-fill-strong)]"
              @update:model-value="(val) => updateSetting({ copyTotpOnAutofill: val })"
            >
              <SwitchThumb
                class="block h-4 w-4 translate-x-0.5 rounded-full bg-white shadow-xs transition-transform data-[state=checked]:translate-x-[18px]"
              />
            </SwitchRoot>
          </div>

          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

          <div class="flex items-center justify-between gap-4 px-4 py-3">
            <div>
              <label for="opt-clipboard-delay" class="block text-[13px] font-medium text-[var(--gv-fg)]">
                Clear clipboard after
              </label>
              <p class="text-xs text-[var(--gv-fg2)]">
                Automatically clear copied secrets after a delay.
              </p>
            </div>
            <select
              id="opt-clipboard-delay"
              class="gv-input w-44 shrink-0"
              :value="String(settings.clipboardClearDelaySeconds)"
              @change="onClipboardDelayChange"
            >
              <option v-for="opt in clipboardDelayOptions" :key="opt.value" :value="String(opt.value)">
                {{ opt.label }}
              </option>
            </select>
          </div>

          <Separator class="h-px w-full bg-[var(--gv-line-soft)]" />

          <div class="px-4 py-3">
            <label for="opt-blocked-domain" class="block text-[13px] font-medium text-[var(--gv-fg)]">
              Blocked domains
            </label>
            <p class="text-xs text-[var(--gv-fg2)]">
              Hide inline autofill and save prompts on these domains and their subdomains.
            </p>
            <form class="mt-2.5 flex items-center gap-2" @submit.prevent="addBlockedDomain">
              <input
                id="opt-blocked-domain"
                v-model="blockedDomainInput"
                type="text"
                placeholder="example.com"
                autocomplete="off"
                spellcheck="false"
                class="gv-input flex-1 text-xs"
              />
              <button
                type="submit"
                class="gv-btn-secondary shrink-0"
                :disabled="saving || !blockedDomainInput.trim()"
              >
                <Plus :size="13" />
                <span>Add</span>
              </button>
            </form>
            <ul
              v-if="settings.blockedDomains.length > 0"
              class="mt-2.5 flex flex-wrap gap-1.5"
            >
              <li
                v-for="domain in settings.blockedDomains"
                :key="domain"
                class="inline-flex items-center gap-1 rounded-md border border-[var(--gv-line)] bg-[var(--gv-panel)] px-2 py-0.5 text-xs text-[var(--gv-fg)]"
              >
                <span class="gv-mono">{{ domain }}</span>
                <button
                  type="button"
                  class="rounded p-0.5 text-[var(--gv-fg3)] hover:text-[var(--gv-danger)]"
                  :aria-label="'Remove ' + domain"
                  @click="removeBlockedDomain(domain)"
                >
                  <X :size="12" />
                </button>
              </li>
            </ul>
          </div>
        </section>

        <section
          class="flex items-start gap-3 rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)] px-4 py-3"
        >
          <Keyboard :size="16" class="mt-0.5 shrink-0 text-[var(--gv-accent)]" />
          <div class="text-xs text-[var(--gv-fg2)]">
            <div class="font-medium text-[var(--gv-fg)]">Keyboard shortcut</div>
            <p class="mt-0.5">
              Bind the <code class="gv-mono rounded bg-[var(--gv-inset)] px-1 py-0.5 text-[11px] text-[var(--gv-fg)]">autofill_login</code>
              command in your browser extension shortcuts page
              (<span class="gv-mono text-[11px]">chrome://extensions/shortcuts</span> or Firefox
              <span class="gv-mono text-[11px]">about:addons</span> &rarr; Manage Extension Shortcuts).
            </p>
          </div>
        </section>
      </template>
    </div>
  </main>
</template>
