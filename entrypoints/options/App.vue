<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { ArrowRightLeft, Keyboard, Loader2, Lock, LogOut, RefreshCw } from "lucide-vue-next";
import { Separator, SwitchRoot, SwitchThumb } from "reka-ui";
import { MAX_ACCOUNTS, type BackendStatus } from "../../src/core/backend/types";
import type { AutoLockTimeout, UserSettings } from "../../src/core/session/session";
import type { UriMatchMode } from "../../src/core/uri/match";
import BrandEmblem from "../../src/ui/BrandEmblem.vue";
import { formatServerHost, sendRequest, subscribeStatusChanged } from "../../src/ui/runtime";

const status = ref<BackendStatus | null>(null);
const settings = ref<UserSettings>({
  autoLockTimeout: 15,
  lockOnIdle: true,
  defaultUriMatch: 0,
  inlineAutofillEnabled: true,
  savePromptEnabled: true,
  copyTotpOnAutofill: false,
  clipboardClearDelaySeconds: 30,
});

const loading = ref(true);
const syncing = ref(false);
const saving = ref(false);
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

const statusLabel = computed(() => {
  switch (status.value?.state) {
    case "unlocked":
      return "Unlocked";
    case "locked":
      return "Locked";
    default:
      return "Signed out";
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
