<script setup lang="ts">
import { nextTick, onUnmounted, ref, watch } from "vue";
import { Loader2, ShieldAlert } from "lucide-vue-next";
import { sendRequest } from "../../../src/ui/runtime";

const props = defineProps<{
  open: boolean;
  actionLabel?: string;
}>();

const emit = defineEmits<{
  verified: [];
  cancel: [];
}>();

const password = ref("");
const errorMessage = ref("");
const checking = ref(false);
const inputRef = ref<HTMLInputElement | null>(null);

function onWindowKeydown(event: KeyboardEvent) {
  if (event.key === "Escape" && props.open && !checking.value) {
    event.preventDefault();
    event.stopPropagation();
    handleCancel();
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      password.value = "";
      errorMessage.value = "";
      checking.value = false;
      window.addEventListener("keydown", onWindowKeydown);
      await nextTick();
      inputRef.value?.focus();
    } else {
      password.value = "";
      errorMessage.value = "";
      window.removeEventListener("keydown", onWindowKeydown);
    }
  },
);

onUnmounted(() => {
  password.value = "";
  window.removeEventListener("keydown", onWindowKeydown);
});

async function submit() {
  if (!password.value || checking.value) {
    return;
  }
  checking.value = true;
  errorMessage.value = "";
  try {
    const result = await sendRequest({
      type: "vault/verify-master-password",
      masterPassword: password.value,
    });
    if (result.valid) {
      password.value = "";
      emit("verified");
      return;
    }
    errorMessage.value = "Incorrect master password.";
    password.value = "";
    await nextTick();
    inputRef.value?.focus();
  } catch (err) {
    password.value = "";
    errorMessage.value =
      err instanceof Error ? err.message : "Could not verify master password.";
  } finally {
    checking.value = false;
  }
}

function handleCancel() {
  password.value = "";
  errorMessage.value = "";
  emit("cancel");
}
</script>

<template>
  <div
    v-if="open"
    role="dialog"
    aria-modal="true"
    aria-label="Master password reprompt"
    tabindex="-1"
    class="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4"
    @keydown.esc.stop.prevent="handleCancel"
  >
    <form
      class="w-full max-w-[300px] rounded-xl border border-[var(--gv-line)] bg-[var(--gv-surface)] p-3.5 shadow-lg"
      @submit.prevent="submit"
    >
      <div class="flex items-start gap-2">
        <ShieldAlert :size="16" class="mt-0.5 shrink-0 text-[var(--gv-accent)]" />
        <div>
          <h3 class="text-[13px] font-semibold text-[var(--gv-fg)]">
            Master password required
          </h3>
          <p class="mt-0.5 text-[11.5px] text-[var(--gv-fg2)]">
            {{ actionLabel || "Confirm your master password to continue." }}
          </p>
        </div>
      </div>

      <input
        ref="inputRef"
        v-model="password"
        type="password"
        placeholder="Master password"
        aria-label="Master password"
        autocomplete="current-password"
        class="gv-input mt-3 text-xs"
        :disabled="checking"
      />

      <p
        v-if="errorMessage"
        role="alert"
        class="mt-1.5 text-[11.5px] text-[var(--gv-danger)]"
      >
        {{ errorMessage }}
      </p>

      <div class="mt-3 flex items-center justify-end gap-1.5">
        <button
          type="button"
          class="gv-btn-ghost text-xs"
          :disabled="checking"
          @click="handleCancel"
        >
          Cancel
        </button>
        <button
          type="submit"
          class="gv-btn-primary text-xs"
          :disabled="checking || !password"
        >
          <Loader2 v-if="checking" :size="12" class="animate-spin" />
          <span>Verify</span>
        </button>
      </div>
    </form>
  </div>
</template>
