<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import type { BackendStatus } from "../../src/core/backend/types";
import { sendRequest, subscribeStatusChanged } from "../../src/ui/runtime";
import LockedView from "./components/LockedView.vue";
import SignInView from "./components/SignInView.vue";
import UnlockedView from "./components/UnlockedView.vue";

const status = ref<BackendStatus>({
  mode: "standalone",
  state: "signed_out",
  unlockMethods: ["master_password"],
  capabilities: {
    canSearchAll: true,
    canViewCipherDetail: true,
    canEditVault: false,
    canSync: true,
    canLockLocally: true,
    canManageAuthLocally: true,
  },
});

async function refreshStatus() {
  try {
    status.value = await sendRequest({ type: "vault/status" });
  } catch {
    // Keep signed_out state when runtime is unavailable.
  }
}

function handleStatusChange(next: BackendStatus) {
  status.value = next;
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
    <UnlockedView
      v-if="status.state === 'unlocked'"
      :status="status"
      @status-updated="handleStatusChange"
    />
    <LockedView
      v-else-if="status.state === 'locked'"
      :status="status"
      @unlocked="handleStatusChange"
      @signed-out="handleStatusChange"
    />
    <SignInView v-else @authenticated="handleStatusChange" />
  </main>
</template>
