<script setup lang="ts">
import { computed, ref } from "vue";
import {
  AlertTriangle,
  Link2,
  Loader2,
  Lock,
  RefreshCw,
  Settings,
  Unlock,
  Unplug,
} from "lucide-vue-next";
import { generatePairingCode } from "../../../src/core/backend/native-bridge";
import type { BackendStatus } from "../../../src/core/backend/types";
import BrandEmblem from "../../../src/ui/BrandEmblem.vue";
import { openOptionsPage, sendRequest } from "../../../src/ui/runtime";

const props = defineProps<{
  status: BackendStatus;
}>();

const emit = defineEmits<{
  statusUpdated: [status: BackendStatus];
}>();

const busy = ref(false);
const pairingCode = ref<string | null>(null);
const errorMessage = ref<string | null>(null);

const formattedCode = computed(() => {
  const code = pairingCode.value;
  if (!code || code.length !== 6) {
    return code ?? "";
  }
  return `${code.slice(0, 3)} ${code.slice(3)}`;
});

const title = computed(() => {
  switch (props.status.state) {
    case "locked":
      return "Vault is locked";
    case "signed_out":
      return "Pair with GoVault Desktop";
    case "account_changed":
      return "Desktop account changed";
    default:
      return "GoVault Desktop not connected";
  }
});

const description = computed(() => {
  switch (props.status.state) {
    case "locked":
      return "Unlock your vault in GoVault Desktop to autofill logins.";
    case "signed_out":
      return "Enable Browser Integration in GoVault Desktop, open Pair browser, then click Pair.";
    case "account_changed":
      return "GoVault Desktop switched to a different account. Pair again to use the active account.";
    default:
      return "Open GoVault Desktop and make sure Browser Integration is enabled.";
  }
});

async function refreshStatus() {
  busy.value = true;
  errorMessage.value = null;
  try {
    const next = await sendRequest({ type: "vault/status" });
    emit("statusUpdated", next);
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : "Could not reach GoVault Desktop.";
  } finally {
    busy.value = false;
  }
}

async function unlockDesktop() {
  busy.value = true;
  errorMessage.value = null;
  try {
    const next = await sendRequest({ type: "vault/unlock" });
    emit("statusUpdated", next);
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : "Could not request unlock from GoVault Desktop.";
  } finally {
    busy.value = false;
  }
}

async function startPairing() {
  busy.value = true;
  errorMessage.value = null;
  const code = generatePairingCode();
  pairingCode.value = code;
  try {
    const next = await sendRequest({ type: "bridge/pair", code });
    emit("statusUpdated", next);
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : "Pairing with GoVault Desktop failed.";
  } finally {
    pairingCode.value = null;
    busy.value = false;
  }
}
</script>

<template>
  <section class="flex h-full flex-col">
    <header
      class="flex items-center justify-between gap-2 border-b border-[var(--gv-line)] bg-[var(--gv-surface)] px-3.5 py-2.5"
    >
      <div class="flex min-w-0 items-center gap-2">
        <BrandEmblem :size="22" class="shrink-0" />
        <span class="truncate text-[13px] font-semibold text-[var(--gv-fg)]">
          GoVault Desktop
        </span>
      </div>
      <button
        type="button"
        class="gv-btn-ghost px-1.5"
        title="Settings"
        aria-label="Open settings"
        @click="openOptionsPage"
      >
        <Settings :size="14" />
      </button>
    </header>

    <div class="flex flex-1 flex-col items-center justify-center p-5">
      <div
        class="w-full rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)] p-4 text-center"
      >
        <div
          class="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full"
          :class="
            status.state === 'account_changed'
              ? 'bg-[var(--gv-danger-soft)] text-[var(--gv-danger)]'
              : status.state === 'disconnected'
                ? 'bg-[var(--gv-inset)] text-[var(--gv-fg2)]'
                : 'bg-[var(--gv-accent-soft)] text-[var(--gv-accent)]'
          "
        >
          <Lock v-if="status.state === 'locked'" :size="18" />
          <Link2 v-else-if="status.state === 'signed_out'" :size="18" />
          <AlertTriangle v-else-if="status.state === 'account_changed'" :size="18" />
          <Unplug v-else :size="18" />
        </div>

        <h1 class="text-sm font-semibold text-[var(--gv-fg)]">{{ title }}</h1>

        <p
          v-if="status.accountLabel && status.state === 'locked'"
          class="mt-1 truncate text-xs font-medium text-[var(--gv-fg)]"
          :title="status.accountLabel"
        >
          {{ status.accountLabel }}
        </p>

        <p class="mt-1.5 text-xs leading-relaxed text-[var(--gv-fg2)]">
          {{ description }}
        </p>

        <div
          v-if="pairingCode"
          class="mt-3 rounded-lg border border-[var(--gv-line)] bg-[var(--gv-panel)] px-3 py-2.5"
        >
          <div class="text-[11px] font-medium text-[var(--gv-fg2)]">
            Compare this code in GoVault Desktop
          </div>
          <div class="gv-mono mt-1 text-lg font-semibold tracking-widest text-[var(--gv-fg)]">
            {{ formattedCode }}
          </div>
        </div>

        <div
          v-if="errorMessage"
          role="alert"
          class="mt-3 rounded-lg bg-[var(--gv-danger-soft)] px-2.5 py-2 text-left text-xs text-[var(--gv-danger)]"
        >
          {{ errorMessage }}
        </div>

        <div class="mt-4 flex flex-col gap-2">
          <button
            v-if="status.state === 'locked'"
            type="button"
            class="gv-btn-primary w-full justify-center"
            :disabled="busy"
            @click="unlockDesktop"
          >
            <Loader2 v-if="busy" :size="14" class="animate-spin" />
            <Unlock v-else :size="14" />
            <span>Unlock with GoVault Desktop</span>
          </button>

          <button
            v-else-if="status.state === 'signed_out' || status.state === 'account_changed'"
            type="button"
            class="gv-btn-primary w-full justify-center"
            :disabled="busy"
            @click="startPairing"
          >
            <Loader2 v-if="busy" :size="14" class="animate-spin" />
            <Link2 v-else :size="14" />
            <span>{{ status.state === "account_changed" ? "Re-pair" : "Pair" }}</span>
          </button>

          <div class="flex items-center gap-2">
            <button
              type="button"
              class="gv-btn-secondary flex-1 justify-center"
              :disabled="busy"
              @click="refreshStatus"
            >
              <RefreshCw :size="13" :class="{ 'animate-spin': busy && !pairingCode }" />
              <span>Retry</span>
            </button>
            <button
              type="button"
              class="gv-btn-secondary flex-1 justify-center"
              @click="openOptionsPage"
            >
              <Settings :size="13" />
              <span>Settings</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>
