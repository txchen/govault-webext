<script setup lang="ts">
import { computed, ref } from "vue";
import { Eye, EyeOff, Loader2, LogOut, Unlock } from "lucide-vue-next";
import { Separator } from "reka-ui";
import type { BackendStatus } from "../../../src/core/backend/types";
import BrandEmblem from "../../../src/ui/BrandEmblem.vue";
import { formatServerHost, sendRequest } from "../../../src/ui/runtime";
import AccountSwitcher from "./AccountSwitcher.vue";

const props = defineProps<{
  status: BackendStatus;
}>();

const emit = defineEmits<{
  unlocked: [status: BackendStatus];
  signedOut: [status: BackendStatus];
  switchAccount: [accountKey: string];
  addAccount: [];
}>();

const masterPassword = ref("");
const showPassword = ref(false);
const busy = ref(false);
const signingOut = ref(false);
const errorMessage = ref("");

const serverHost = computed(() => formatServerHost(props.status.serverUrl));

async function unlock() {
  errorMessage.value = "";
  if (!masterPassword.value) {
    errorMessage.value = "Enter your master password.";
    return;
  }

  busy.value = true;
  try {
    const next = await sendRequest({
      type: "vault/unlock",
      masterPassword: masterPassword.value,
    });
    masterPassword.value = "";
    emit("unlocked", next);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Could not unlock vault.";
  } finally {
    busy.value = false;
  }
}

async function signOut() {
  errorMessage.value = "";
  signingOut.value = true;
  try {
    const next = await sendRequest({ type: "vault/logout" });
    emit("signedOut", next);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Could not sign out.";
  } finally {
    signingOut.value = false;
  }
}
</script>

<template>
  <section class="flex flex-col p-4">
    <header class="flex items-center gap-2.5">
      <BrandEmblem :size="28" />
      <div class="min-w-0 flex-1">
        <h1 class="text-sm font-semibold tracking-tight text-[var(--gv-fg)]">GoVault</h1>
        <p class="truncate text-[11.5px] text-[var(--gv-fg2)]">
          Vault locked
        </p>
      </div>
      <span
        v-if="serverHost"
        class="max-w-[120px] truncate rounded-md bg-[var(--gv-inset)] px-2 py-0.5 text-[11px] text-[var(--gv-fg2)]"
        :title="status.serverUrl"
      >
        {{ serverHost }}
      </span>
    </header>

    <div class="mt-3">
      <AccountSwitcher
        :accounts="status.accounts ?? []"
        :active-account-key="status.activeAccountKey"
        :fallback-label="status.accountLabel || status.email || 'Vault locked'"
        @switch="emit('switchAccount', $event)"
        @add-account="emit('addAccount')"
      />
    </div>

    <Separator class="my-3 h-px w-full bg-[var(--gv-line)]" />

    <div
      v-if="errorMessage"
      role="alert"
      class="mb-3 rounded-lg bg-[var(--gv-danger-soft)] px-2.5 py-2 text-xs text-[var(--gv-danger)]"
    >
      {{ errorMessage }}
    </div>

    <form class="flex flex-col gap-3" @submit.prevent="unlock">
      <div>
        <label for="gv-unlock-password" class="mb-1 block text-xs font-medium text-[var(--gv-fg2)]">
          Master password
        </label>
        <div class="relative">
          <input
            id="gv-unlock-password"
            v-model="masterPassword"
            :type="showPassword ? 'text' : 'password'"
            autocomplete="current-password"
            placeholder="Enter master password"
            class="gv-input pr-9"
            autofocus
            required
          />
          <button
            type="button"
            class="absolute inset-y-0 right-1.5 flex items-center px-1 text-[var(--gv-fg2)] hover:text-[var(--gv-fg)]"
            :aria-label="showPassword ? 'Hide master password' : 'Show master password'"
            @click="showPassword = !showPassword"
          >
            <EyeOff v-if="showPassword" :size="15" />
            <Eye v-else :size="15" />
          </button>
        </div>
      </div>

      <button type="submit" class="gv-btn-primary w-full" :disabled="busy">
        <Loader2 v-if="busy" :size="15" class="animate-spin" />
        <Unlock v-else :size="15" />
        <span>{{ busy ? "Unlocking..." : "Unlock" }}</span>
      </button>
    </form>

    <div class="mt-3 flex justify-center">
      <button
        type="button"
        class="gv-btn-ghost text-[var(--gv-danger)]"
        :disabled="signingOut"
        @click="signOut"
      >
        <LogOut :size="13" />
        <span>{{ signingOut ? "Signing out..." : "Sign out" }}</span>
      </button>
    </div>
  </section>
</template>
