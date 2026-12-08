<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import type { BackendStatus } from "../../src/core/backend/types";
import { sendRequest, subscribeStatusChanged } from "../../src/ui/runtime";
import LockedView from "./components/LockedView.vue";
import NativeBridgeView from "./components/NativeBridgeView.vue";
import SignInView from "./components/SignInView.vue";
import UnlockedView from "./components/UnlockedView.vue";

const status = ref<BackendStatus>({
  mode: "standalone",
  state: "signed_out",
  accounts: [],
  unlockMethods: ["master_password"],
  capabilities: {
    canSearchAll: true,
    canViewCipherDetail: true,
    canEditVault: true,
    canSync: true,
    canLockLocally: true,
    canManageAuthLocally: true,
  },
});

const addingAccount = ref(false);

async function refreshStatus() {
  try {
    status.value = await sendRequest({ type: "vault/status" });
  } catch {
    // Keep signed_out state when runtime is unavailable.
  }
}

function handleStatusChange(next: BackendStatus) {
  status.value = next;
  if (next.state === "signed_out") {
    addingAccount.value = false;
  }
}

function handleAuthenticated(next: BackendStatus) {
  status.value = next;
  addingAccount.value = false;
}

async function handleSwitchAccount(accountKey: string) {
  if (accountKey === status.value.activeAccountKey) {
    addingAccount.value = false;
    return;
  }
  try {
    const next = await sendRequest({ type: "vault/switch-account", accountKey });
    status.value = next;
    addingAccount.value = false;
  } catch {
    // Keep current view if switch fails.
  }
}

let unsubscribeStatus: (() => void) | null = null;

onMounted(() => {
  unsubscribeStatus = subscribeStatusChanged(handleStatusChange);
  void refreshStatus();
});

onUnmounted(() => {
  unsubscribeStatus?.();
  unsubscribeStatus = null;
});
</script>

<template>
  <main
    class="flex h-[520px] w-[360px] flex-col overflow-hidden bg-[var(--gv-canvas)] text-[var(--gv-fg)]"
  >
    <NativeBridgeView
      v-if="status.mode === 'native-bridge' && status.state !== 'unlocked'"
      :status="status"
      @status-updated="handleStatusChange"
    />
    <SignInView
      v-else-if="status.state === 'signed_out' || addingAccount"
      :accounts="status.accounts ?? []"
      :active-account-key="status.activeAccountKey"
      :can-cancel="addingAccount && status.state !== 'signed_out'"
      @authenticated="handleAuthenticated"
      @cancel="addingAccount = false"
      @switch-account="handleSwitchAccount"
    />
    <UnlockedView
      v-else-if="status.state === 'unlocked'"
      :key="status.activeAccountKey ?? 'none'"
      :status="status"
      @status-updated="handleStatusChange"
      @switch-account="handleSwitchAccount"
      @add-account="addingAccount = true"
    />
    <LockedView
      v-else
      :key="status.activeAccountKey ?? 'none'"
      :status="status"
      @unlocked="handleStatusChange"
      @signed-out="handleStatusChange"
      @switch-account="handleSwitchAccount"
      @add-account="addingAccount = true"
    />
  </main>
</template>
