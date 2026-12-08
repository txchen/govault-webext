<script setup lang="ts">
import { onUnmounted, ref, watch } from "vue";
import { ArrowLeft, Check, Copy, RefreshCw } from "lucide-vue-next";
import {
  DEFAULT_PASSPHRASE_WORDS,
  DEFAULT_PASSWORD_LENGTH,
  PASSPHRASE_MAX_WORDS,
  PASSPHRASE_MIN_WORDS,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  generatePassphrase,
  generatePassword,
  type PassphraseSeparator,
} from "../../../src/core/generator";
import { copyToClipboard } from "../../../src/ui/runtime";

const props = defineProps<{
  selectMode?: boolean;
}>();

const emit = defineEmits<{
  back: [];
  use: [value: string];
}>();

type GeneratorMode = "password" | "passphrase";

const mode = ref<GeneratorMode>("password");

const length = ref(DEFAULT_PASSWORD_LENGTH);
const uppercase = ref(true);
const lowercase = ref(true);
const numbers = ref(true);
const special = ref(true);
const excludeAmbiguous = ref(false);

const wordCount = ref(DEFAULT_PASSPHRASE_WORDS);
const separator = ref<PassphraseSeparator>("-");
const capitalize = ref(true);
const includeNumber = ref(true);

const output = ref("");
const copied = ref(false);
const errorMessage = ref("");
let copyResetTimer: ReturnType<typeof setTimeout> | null = null;

function enabledClassCount(): number {
  return (
    Number(uppercase.value) +
    Number(lowercase.value) +
    Number(numbers.value) +
    Number(special.value)
  );
}

function regenerate() {
  errorMessage.value = "";
  try {
    output.value =
      mode.value === "password"
        ? generatePassword({
            length: length.value,
            uppercase: uppercase.value,
            lowercase: lowercase.value,
            numbers: numbers.value,
            special: special.value,
            excludeAmbiguous: excludeAmbiguous.value,
          })
        : generatePassphrase({
            wordCount: wordCount.value,
            separator: separator.value,
            capitalize: capitalize.value,
            includeNumber: includeNumber.value,
          });
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Could not generate value.";
  }
}

async function copyOutput() {
  if (!output.value) {
    return;
  }
  try {
    await copyToClipboard(output.value, true);
    copied.value = true;
    if (copyResetTimer !== null) {
      clearTimeout(copyResetTimer);
    }
    copyResetTimer = setTimeout(() => {
      copied.value = false;
    }, 1500);
  } catch {
    errorMessage.value = "Could not copy to clipboard.";
  }
}

function useOutput() {
  if (!output.value) {
    return;
  }
  emit("use", output.value);
}

watch(
  [
    mode,
    length,
    uppercase,
    lowercase,
    numbers,
    special,
    excludeAmbiguous,
    wordCount,
    separator,
    capitalize,
    includeNumber,
  ],
  () => {
    regenerate();
  },
  { immediate: true },
);

onUnmounted(() => {
  if (copyResetTimer !== null) {
    clearTimeout(copyResetTimer);
  }
});
</script>

<template>
  <section class="flex h-full flex-col">
    <header
      class="flex items-center gap-2 border-b border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-2.5"
    >
      <button
        type="button"
        class="gv-btn-ghost -ml-1 px-1.5"
        aria-label="Back"
        @click="emit('back')"
      >
        <ArrowLeft :size="15" />
      </button>
      <h2 class="flex-1 text-sm font-semibold text-[var(--gv-fg)]">Generator</h2>
    </header>

    <div class="flex-1 overflow-y-auto p-3">
      <div class="flex flex-col gap-3">
        <div
          class="grid grid-cols-2 gap-1 rounded-lg border border-[var(--gv-line)] bg-[var(--gv-inset)] p-0.5"
          role="tablist"
          aria-label="Generator mode"
        >
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'password'"
            class="rounded-md py-1.5 text-xs font-medium transition-colors"
            :class="
              mode === 'password'
                ? 'bg-[var(--gv-surface)] text-[var(--gv-fg)] shadow-xs'
                : 'text-[var(--gv-fg2)] hover:text-[var(--gv-fg)]'
            "
            @click="mode = 'password'"
          >
            Password
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'passphrase'"
            class="rounded-md py-1.5 text-xs font-medium transition-colors"
            :class="
              mode === 'passphrase'
                ? 'bg-[var(--gv-surface)] text-[var(--gv-fg)] shadow-xs'
                : 'text-[var(--gv-fg2)] hover:text-[var(--gv-fg)]'
            "
            @click="mode = 'passphrase'"
          >
            Passphrase
          </button>
        </div>

        <div class="rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] p-3">
          <div
            data-testid="generator-output"
            class="gv-mono min-h-[44px] break-all text-[13.5px] leading-relaxed text-[var(--gv-fg)] select-all"
          >
            {{ output }}
          </div>
          <div class="mt-2.5 flex items-center justify-end gap-1.5">
            <button
              type="button"
              class="gv-btn-secondary px-2.5 py-1 text-xs"
              aria-label="Regenerate"
              @click="regenerate"
            >
              <RefreshCw :size="13" />
              <span>Regenerate</span>
            </button>
            <button
              type="button"
              class="gv-btn-secondary px-2.5 py-1 text-xs"
              aria-label="Copy generated value"
              @click="copyOutput"
            >
              <Check v-if="copied" :size="13" class="text-[var(--gv-success)]" />
              <Copy v-else :size="13" />
              <span>{{ copied ? "Copied" : "Copy" }}</span>
            </button>
          </div>
        </div>

        <div
          v-if="errorMessage"
          role="alert"
          class="rounded-lg bg-[var(--gv-danger-soft)] px-2.5 py-1.5 text-xs text-[var(--gv-danger)]"
        >
          {{ errorMessage }}
        </div>

        <button
          v-if="props.selectMode"
          type="button"
          class="gv-btn-primary w-full"
          @click="useOutput"
        >
          {{ mode === "password" ? "Use password" : "Use passphrase" }}
        </button>

        <div
          v-if="mode === 'password'"
          class="flex flex-col gap-2.5 rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] p-3"
        >
          <div>
            <div class="mb-1 flex items-center justify-between text-xs">
              <label for="gv-gen-length" class="font-medium text-[var(--gv-fg)]">Length</label>
              <span class="gv-mono text-[var(--gv-fg2)]">{{ length }}</span>
            </div>
            <input
              id="gv-gen-length"
              v-model.number="length"
              type="range"
              :min="PASSWORD_MIN_LENGTH"
              :max="PASSWORD_MAX_LENGTH"
              class="w-full accent-[var(--gv-accent)]"
            />
          </div>

          <label class="flex items-center justify-between text-xs text-[var(--gv-fg)]">
            <span>Uppercase (A-Z)</span>
            <input
              v-model="uppercase"
              type="checkbox"
              :disabled="uppercase && enabledClassCount() <= 1"
              class="accent-[var(--gv-accent)]"
            />
          </label>
          <label class="flex items-center justify-between text-xs text-[var(--gv-fg)]">
            <span>Lowercase (a-z)</span>
            <input
              v-model="lowercase"
              type="checkbox"
              :disabled="lowercase && enabledClassCount() <= 1"
              class="accent-[var(--gv-accent)]"
            />
          </label>
          <label class="flex items-center justify-between text-xs text-[var(--gv-fg)]">
            <span>Numbers (0-9)</span>
            <input
              v-model="numbers"
              type="checkbox"
              :disabled="numbers && enabledClassCount() <= 1"
              class="accent-[var(--gv-accent)]"
            />
          </label>
          <label class="flex items-center justify-between text-xs text-[var(--gv-fg)]">
            <span>Special (!@#$%^&amp;*)</span>
            <input
              v-model="special"
              type="checkbox"
              :disabled="special && enabledClassCount() <= 1"
              class="accent-[var(--gv-accent)]"
            />
          </label>
          <label class="flex items-center justify-between text-xs text-[var(--gv-fg)]">
            <span>Exclude ambiguous (I l 1 O 0)</span>
            <input
              v-model="excludeAmbiguous"
              type="checkbox"
              class="accent-[var(--gv-accent)]"
            />
          </label>
        </div>

        <div
          v-else
          class="flex flex-col gap-2.5 rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] p-3"
        >
          <div>
            <div class="mb-1 flex items-center justify-between text-xs">
              <label for="gv-gen-words" class="font-medium text-[var(--gv-fg)]">Words</label>
              <span class="gv-mono text-[var(--gv-fg2)]">{{ wordCount }}</span>
            </div>
            <input
              id="gv-gen-words"
              v-model.number="wordCount"
              type="range"
              :min="PASSPHRASE_MIN_WORDS"
              :max="PASSPHRASE_MAX_WORDS"
              class="w-full accent-[var(--gv-accent)]"
            />
          </div>

          <div class="flex items-center justify-between gap-2 text-xs">
            <label for="gv-gen-sep" class="font-medium text-[var(--gv-fg)]">Separator</label>
            <select
              id="gv-gen-sep"
              v-model="separator"
              class="gv-input w-auto py-1 text-xs"
            >
              <option value="-">Hyphen (-)</option>
              <option value="_">Underscore (_)</option>
              <option value=".">Period (.)</option>
              <option value=" ">Space</option>
            </select>
          </div>

          <label class="flex items-center justify-between text-xs text-[var(--gv-fg)]">
            <span>Capitalize words</span>
            <input v-model="capitalize" type="checkbox" class="accent-[var(--gv-accent)]" />
          </label>

          <label class="flex items-center justify-between text-xs text-[var(--gv-fg)]">
            <span>Include number</span>
            <input v-model="includeNumber" type="checkbox" class="accent-[var(--gv-accent)]" />
          </label>
        </div>
      </div>
    </div>
  </section>
</template>
