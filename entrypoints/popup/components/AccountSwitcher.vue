<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { Check, ChevronDown, UserPlus } from "lucide-vue-next";
import { MAX_ACCOUNTS, type AccountSummary } from "../../../src/core/backend/types";

const props = defineProps<{
  accounts: AccountSummary[];
  activeAccountKey?: string;
  fallbackLabel?: string;
  compact?: boolean;
  hideAdd?: boolean;
}>();

const emit = defineEmits<{
  switch: [accountKey: string];
  addAccount: [];
}>();

const open = ref(false);
const rootEl = ref<HTMLElement | null>(null);

const activeAccount = computed(() => {
  if (props.activeAccountKey) {
    const found = props.accounts.find((entry) => entry.key === props.activeAccountKey);
    if (found) {
      return found;
    }
  }
  return props.accounts.find((entry) => entry.active) ?? props.accounts[0] ?? null;
});

const triggerLabel = computed(() => {
  return activeAccount.value?.label || props.fallbackLabel || "Accounts";
});

const atLimit = computed(() => props.accounts.length >= MAX_ACCOUNTS);

function toggle() {
  open.value = !open.value;
}

function close() {
  open.value = false;
}

function selectAccount(account: AccountSummary) {
  close();
  emit("switch", account.key);
}

function requestAddAccount() {
  if (atLimit.value) {
    return;
  }
  close();
  emit("addAccount");
}

function onDocumentClick(event: MouseEvent) {
  if (!open.value || !rootEl.value) {
    return;
  }
  if (!rootEl.value.contains(event.target as Node)) {
    close();
  }
}

function onKeydown(event: KeyboardEvent) {
  if (open.value && event.key === "Escape") {
    close();
  }
}

onMounted(() => {
  document.addEventListener("mousedown", onDocumentClick);
  document.addEventListener("keydown", onKeydown);
});

onUnmounted(() => {
  document.removeEventListener("mousedown", onDocumentClick);
  document.removeEventListener("keydown", onKeydown);
});
</script>

<template>
  <div ref="rootEl" class="relative min-w-0">
    <button
      type="button"
      aria-label="Switch account"
      aria-haspopup="menu"
      :aria-expanded="open"
      :title="triggerLabel"
      class="flex max-w-full items-center gap-1 rounded-md text-left transition-colors hover:bg-[var(--gv-fill)]"
      :class="
        compact
          ? 'px-1.5 py-1 text-xs font-medium text-[var(--gv-fg)]'
          : 'w-full justify-between border border-[var(--gv-line)] bg-[var(--gv-surface)] px-2.5 py-1.5 text-xs text-[var(--gv-fg)]'
      "
      @click="toggle"
    >
      <span class="min-w-0 truncate">{{ triggerLabel }}</span>
      <ChevronDown
        :size="13"
        class="shrink-0 text-[var(--gv-fg2)] transition-transform"
        :class="{ 'rotate-180': open }"
      />
    </button>

    <div
      v-if="open"
      role="menu"
      aria-label="Accounts"
      class="absolute left-0 z-30 mt-1.5 w-64 overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] py-1 shadow-lg"
    >
      <button
        v-for="account in accounts"
        :key="account.key"
        type="button"
        role="menuitem"
        class="flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-[var(--gv-fill)]"
        :class="
          account.key === activeAccount?.key
            ? 'font-medium text-[var(--gv-fg)]'
            : 'text-[var(--gv-fg2)]'
        "
        :title="account.label"
        @click="selectAccount(account)"
      >
        <span class="min-w-0 flex-1 truncate">{{ account.label }}</span>
        <Check
          v-if="account.key === activeAccount?.key"
          :size="13"
          class="shrink-0 text-[var(--gv-accent)]"
          aria-label="Active account"
        />
      </button>

      <template v-if="!hideAdd">
        <div class="my-1 h-px bg-[var(--gv-line-soft)]" />
        <button
          type="button"
          role="menuitem"
          :disabled="atLimit"
          class="flex w-full items-center gap-1.5 px-2.5 py-1.5 text-left text-xs transition-colors"
          :class="
            atLimit
              ? 'cursor-not-allowed text-[var(--gv-fg3)]'
              : 'font-medium text-[var(--gv-accent)] hover:bg-[var(--gv-fill)]'
          "
          :title="atLimit ? `Maximum of ${MAX_ACCOUNTS} accounts reached` : 'Add another account'"
          @click="requestAddAccount"
        >
          <UserPlus :size="13" class="shrink-0" />
          <span class="truncate">
            {{ atLimit ? `Account limit reached (${accounts.length}/${MAX_ACCOUNTS})` : "Add account" }}
          </span>
        </button>
      </template>
    </div>
  </div>
</template>
