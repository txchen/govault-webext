<script setup lang="ts">
import { computed, ref } from "vue";
import {
  ArrowLeft,
  Dices,
  Eye,
  EyeOff,
  Loader2,
  Plus,
  Trash2,
} from "lucide-vue-next";
import type { CipherDetail, CipherUri } from "../../../src/core/backend/types";
import { sendRequest } from "../../../src/ui/runtime";
import GeneratorView from "./GeneratorView.vue";

interface EditableUri {
  uri: string;
  match: string;
}

const props = defineProps<{
  mode: "create" | "edit";
  initialCipher?: CipherDetail | null;
  initialUrl?: string;
}>();

const emit = defineEmits<{
  cancel: [];
  saved: [cipher: CipherDetail];
  deleted: [id: string];
}>();

function deriveInitialFromUrl(rawUrl?: string): { name: string; uri: string } {
  if (!rawUrl) {
    return { name: "", uri: "" };
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { name: "", uri: "" };
    }
    const host = parsed.hostname.replace(/^www\./i, "");
    return { name: host, uri: rawUrl };
  } catch {
    return { name: "", uri: "" };
  }
}

const urlSeed = props.mode === "create" ? deriveInitialFromUrl(props.initialUrl) : { name: "", uri: "" };

const name = ref(props.mode === "edit" ? props.initialCipher?.name ?? "" : urlSeed.name);
const username = ref(props.mode === "edit" ? props.initialCipher?.username ?? "" : "");
const password = ref(props.mode === "edit" ? props.initialCipher?.password ?? "" : "");
const totp = ref(props.mode === "edit" ? props.initialCipher?.totp ?? "" : "");
const notes = ref(props.mode === "edit" ? props.initialCipher?.notes ?? "" : "");

function buildInitialUris(): EditableUri[] {
  if (props.mode === "edit" && props.initialCipher?.uris.length) {
    return props.initialCipher.uris.map((entry) => ({
      uri: entry.uri,
      match: entry.match === null || entry.match === undefined ? "" : String(entry.match),
    }));
  }
  if (props.mode === "create" && urlSeed.uri) {
    return [{ uri: urlSeed.uri, match: "" }];
  }
  return [];
}

const uris = ref<EditableUri[]>(buildInitialUris());
const revealPassword = ref(false);
const showGenerator = ref(false);
const saving = ref(false);
const deleting = ref(false);
const confirmDelete = ref(false);
const errorMessage = ref("");

const canSave = computed(() => name.value.trim().length > 0 && !saving.value && !deleting.value);

function addUri() {
  uris.value.push({ uri: "", match: "" });
}

function removeUri(index: number) {
  uris.value.splice(index, 1);
}

function serializeUris(): CipherUri[] {
  const out: CipherUri[] = [];
  for (const entry of uris.value) {
    const trimmed = entry.uri.trim();
    if (!trimmed) {
      continue;
    }
    const parsedMatch = entry.match === "" ? null : Number.parseInt(entry.match, 10);
    out.push({
      uri: trimmed,
      match: Number.isInteger(parsedMatch) ? parsedMatch : null,
    });
  }
  return out;
}

function applyGeneratedPassword(value: string) {
  password.value = value;
  showGenerator.value = false;
}

async function handleSubmit() {
  if (saving.value || deleting.value) {
    return;
  }
  const trimmedName = name.value.trim();
  if (!trimmedName) {
    errorMessage.value = "Name is required.";
    return;
  }

  saving.value = true;
  errorMessage.value = "";
  try {
    const payload = {
      name: trimmedName,
      username: username.value,
      password: password.value,
      totp: totp.value,
      uris: serializeUris(),
      notes: notes.value,
    };

    const result =
      props.mode === "edit" && props.initialCipher
        ? await sendRequest({
            type: "vault/update-login",
            input: {
              id: props.initialCipher.id,
              ...payload,
            },
          })
        : await sendRequest({
            type: "vault/create-login",
            input: payload,
          });

    emit("saved", result);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Could not save item.";
  } finally {
    saving.value = false;
  }
}

async function handleDelete() {
  if (!props.initialCipher || saving.value || deleting.value) {
    return;
  }
  deleting.value = true;
  errorMessage.value = "";
  try {
    await sendRequest({
      type: "vault/delete-cipher",
      id: props.initialCipher.id,
    });
    emit("deleted", props.initialCipher.id);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Could not delete item.";
  } finally {
    deleting.value = false;
  }
}
</script>

<template>
  <GeneratorView
    v-if="showGenerator"
    :select-mode="true"
    @back="showGenerator = false"
    @use="applyGeneratedPassword"
  />

  <section v-else class="flex h-full flex-col">
    <header
      class="flex items-center gap-2 border-b border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-2.5"
    >
      <button
        type="button"
        class="gv-btn-ghost -ml-1 px-1.5"
        aria-label="Cancel"
        @click="emit('cancel')"
      >
        <ArrowLeft :size="15" />
      </button>
      <h2 class="flex-1 text-sm font-semibold text-[var(--gv-fg)]">
        {{ mode === "edit" ? "Edit login" : "New login" }}
      </h2>
      <button
        type="button"
        class="gv-btn-primary px-2.5 py-1 text-xs"
        :disabled="!canSave"
        @click="handleSubmit"
      >
        <Loader2 v-if="saving" :size="12" class="animate-spin" />
        <span>Save</span>
      </button>
    </header>

    <form class="flex-1 overflow-y-auto p-3" @submit.prevent="handleSubmit">
      <div class="flex flex-col gap-2.5">
        <div
          v-if="errorMessage"
          role="alert"
          class="rounded-lg bg-[var(--gv-danger-soft)] px-2.5 py-1.5 text-xs text-[var(--gv-danger)]"
        >
          {{ errorMessage }}
        </div>

        <div>
          <label for="gv-edit-name" class="mb-1 block text-[11px] font-medium text-[var(--gv-fg2)]">
            Name
          </label>
          <input
            id="gv-edit-name"
            v-model="name"
            type="text"
            required
            placeholder="e.g. GitHub"
            class="gv-input text-xs"
          />
        </div>

        <div>
          <label
            for="gv-edit-username"
            class="mb-1 block text-[11px] font-medium text-[var(--gv-fg2)]"
          >
            Username
          </label>
          <input
            id="gv-edit-username"
            v-model="username"
            type="text"
            autocomplete="off"
            placeholder="name@example.com"
            class="gv-input text-xs"
          />
        </div>

        <div>
          <label
            for="gv-edit-password"
            class="mb-1 block text-[11px] font-medium text-[var(--gv-fg2)]"
          >
            Password
          </label>
          <div class="flex items-center gap-1">
            <div class="relative flex-1">
              <input
                id="gv-edit-password"
                v-model="password"
                :type="revealPassword ? 'text' : 'password'"
                autocomplete="new-password"
                class="gv-input gv-mono pr-8 text-xs"
              />
              <button
                type="button"
                class="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-1 text-[var(--gv-fg2)] hover:text-[var(--gv-fg)]"
                :aria-label="revealPassword ? 'Hide password' : 'Reveal password'"
                @click="revealPassword = !revealPassword"
              >
                <EyeOff v-if="revealPassword" :size="13" />
                <Eye v-else :size="13" />
              </button>
            </div>
            <button
              type="button"
              class="gv-btn-secondary shrink-0 px-2 py-1.5"
              title="Generate password"
              aria-label="Generate password"
              @click="showGenerator = true"
            >
              <Dices :size="14" />
            </button>
          </div>
        </div>

        <div>
          <label for="gv-edit-totp" class="mb-1 block text-[11px] font-medium text-[var(--gv-fg2)]">
            Authenticator key (TOTP)
          </label>
          <input
            id="gv-edit-totp"
            v-model="totp"
            type="text"
            autocomplete="off"
            placeholder="Base32 secret or otpauth:// URI"
            class="gv-input gv-mono text-xs"
          />
        </div>

        <div>
          <div class="mb-1 flex items-center justify-between">
            <span class="text-[11px] font-medium text-[var(--gv-fg2)]">Websites</span>
            <button
              type="button"
              class="gv-btn-ghost px-1.5 py-0.5 text-[11px] text-[var(--gv-accent)]"
              @click="addUri"
            >
              <Plus :size="12" />
              <span>Add website</span>
            </button>
          </div>

          <div v-if="uris.length > 0" class="flex flex-col gap-1.5">
            <div
              v-for="(entry, index) in uris"
              :key="index"
              class="flex flex-col gap-1 rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] p-2"
            >
              <div class="flex items-center gap-1">
                <input
                  v-model="entry.uri"
                  type="text"
                  placeholder="https://example.com"
                  :aria-label="'Website ' + (index + 1)"
                  class="gv-input flex-1 py-1 text-xs"
                />
                <button
                  type="button"
                  class="gv-btn-ghost shrink-0 px-1.5 text-[var(--gv-fg3)] hover:text-[var(--gv-danger)]"
                  :aria-label="'Remove website ' + (index + 1)"
                  @click="removeUri(index)"
                >
                  <Trash2 :size="13" />
                </button>
              </div>
              <select
                v-model="entry.match"
                :aria-label="'Match mode for website ' + (index + 1)"
                class="gv-input py-1 text-[11px]"
              >
                <option value="">Default match</option>
                <option value="0">Base domain</option>
                <option value="1">Host</option>
                <option value="2">Starts with</option>
                <option value="3">Exact</option>
                <option value="4">Regular expression</option>
                <option value="5">Never</option>
              </select>
            </div>
          </div>
        </div>

        <div>
          <label
            for="gv-edit-notes"
            class="mb-1 block text-[11px] font-medium text-[var(--gv-fg2)]"
          >
            Notes
          </label>
          <textarea
            id="gv-edit-notes"
            v-model="notes"
            rows="3"
            class="gv-input resize-y text-xs"
          />
        </div>

        <div
          v-if="mode === 'edit' && initialCipher"
          class="mt-1 border-t border-[var(--gv-line)] pt-2.5"
        >
          <div
            v-if="confirmDelete"
            class="flex items-center justify-between gap-2 rounded-lg bg-[var(--gv-danger-soft)] px-2.5 py-2"
          >
            <span class="text-xs font-medium text-[var(--gv-danger)]">Delete this login?</span>
            <div class="flex items-center gap-1">
              <button
                type="button"
                class="gv-btn-secondary px-2 py-1 text-xs"
                :disabled="saving || deleting"
                @click="confirmDelete = false"
              >
                Cancel
              </button>
              <button
                type="button"
                class="inline-flex items-center gap-1 rounded-md bg-[var(--gv-danger)] px-2.5 py-1 text-xs font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
                :disabled="saving || deleting"
                @click="handleDelete"
              >
                <Loader2 v-if="deleting" :size="12" class="animate-spin" />
                <span>Confirm delete</span>
              </button>
            </div>
          </div>

          <button
            v-else
            type="button"
            class="gv-btn-ghost w-full justify-center text-xs text-[var(--gv-danger)] hover:bg-[var(--gv-danger-soft)] hover:text-[var(--gv-danger)]"
            :disabled="saving || deleting"
            @click="confirmDelete = true"
          >
            <Trash2 :size="13" />
            <span>Delete item</span>
          </button>
        </div>
      </div>
    </form>
  </section>
</template>
