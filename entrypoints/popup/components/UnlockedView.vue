<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import {
  Dices,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Settings,
  ShieldCheck,
  Star,
  User,
  Wand2,
  X,
} from "lucide-vue-next";
import type {
  BackendStatus,
  CipherDetail,
  CipherSummary,
  MatchSummary,
} from "../../../src/core/backend/types";
import BrandEmblem from "../../../src/ui/BrandEmblem.vue";
import ItemEmblem from "../../../src/ui/ItemEmblem.vue";
import {
  copyToClipboard,
  getActiveTab,
  openOptionsPage,
  sendRequest,
  type ActiveTabInfo,
} from "../../../src/ui/runtime";
import AccountSwitcher from "./AccountSwitcher.vue";
import CipherEditorView from "./CipherEditorView.vue";
import GeneratorView from "./GeneratorView.vue";
import ItemDetailView from "./ItemDetailView.vue";
import RepromptDialog from "./RepromptDialog.vue";

const props = defineProps<{
  status: BackendStatus;
}>();

const emit = defineEmits<{
  statusUpdated: [status: BackendStatus];
  switchAccount: [accountKey: string];
  addAccount: [];
}>();

type SubView = "list" | "detail" | "generator" | "create" | "edit";

const activeTab = ref<ActiveTabInfo | null>(null);
const matches = ref<MatchSummary[]>([]);
const items = ref<CipherSummary[]>([]);
const query = ref("");
const subView = ref<SubView>("list");
const selectedCipherId = ref<string | null>(null);
const editingCipher = ref<CipherDetail | null>(null);

const loadingMatches = ref(true);
const syncing = ref(false);
const banner = ref<{ kind: "error" | "info"; text: string } | null>(null);
const repromptOpen = ref(false);
const repromptLabel = ref("");
let pendingRepromptAction: (() => void) | null = null;
let bannerTimer: ReturnType<typeof setTimeout> | null = null;
let searchTimer: ReturnType<typeof setTimeout> | null = null;

function requireReprompt(
  reprompt: boolean,
  label: string,
  action: () => void,
) {
  if (!reprompt || !props.status.capabilities.canManageAuthLocally) {
    action();
    return;
  }
  repromptLabel.value = label;
  pendingRepromptAction = action;
  repromptOpen.value = true;
}

function handleRepromptVerified() {
  repromptOpen.value = false;
  const action = pendingRepromptAction;
  pendingRepromptAction = null;
  action?.();
}

function handleRepromptCancel() {
  repromptOpen.value = false;
  pendingRepromptAction = null;
}

const activeHost = computed(() => {
  if (!activeTab.value?.url) {
    return "";
  }
  try {
    return new URL(activeTab.value.url).hostname;
  } catch {
    return "";
  }
});

const matchingIds = computed(() => new Set(matches.value.map((item) => item.id)));

function showBanner(kind: "error" | "info", text: string) {
  banner.value = { kind, text };
  if (bannerTimer !== null) {
    clearTimeout(bannerTimer);
  }
  if (kind === "info") {
    bannerTimer = setTimeout(() => {
      banner.value = null;
    }, 2000);
  }
}

async function loadMatches() {
  loadingMatches.value = true;
  try {
    activeTab.value = await getActiveTab();
    if (activeTab.value) {
      matches.value = await sendRequest({
        type: "vault/matches-for-tab",
        tabId: activeTab.value.id,
      });
    } else {
      matches.value = [];
    }
  } catch {
    matches.value = [];
  } finally {
    loadingMatches.value = false;
  }
}

async function runSearch(searchText: string) {
  try {
    items.value = await sendRequest({
      type: "vault/search",
      query: searchText,
    });
  } catch (err) {
    showBanner("error", err instanceof Error ? err.message : "Search failed.");
  }
}

async function syncVault() {
  syncing.value = true;
  banner.value = null;
  try {
    const next = await sendRequest({ type: "vault/sync" });
    emit("statusUpdated", next);
    await Promise.all([loadMatches(), runSearch(query.value)]);
    showBanner("info", "Vault synced.");
  } catch (err) {
    showBanner("error", err instanceof Error ? err.message : "Sync failed.");
  } finally {
    syncing.value = false;
  }
}

async function lockVault() {
  try {
    const next = await sendRequest({ type: "vault/lock" });
    emit("statusUpdated", next);
  } catch (err) {
    showBanner("error", err instanceof Error ? err.message : "Could not lock vault.");
  }
}

async function fillMatch(id: string, revision: string) {
  if (!activeTab.value) {
    showBanner("error", "No active tab to fill.");
    return;
  }
  try {
    const result = await sendRequest({
      type: "vault/fill-tab",
      tabId: activeTab.value.id,
      id,
      revision,
    });
    if (!result.filled) {
      showBanner("error", "No login fields found on this page.");
      return;
    }
    showBanner("info", result.totp ? "Filled login and copied TOTP." : "Filled login.");
  } catch (err) {
    showBanner("error", err instanceof Error ? err.message : "Autofill failed on this page.");
  }
}

async function fillFromDetail(cipher: CipherDetail) {
  if (!activeTab.value) {
    showBanner("error", "No active tab to fill.");
    return;
  }
  if (cipher.type === 3) {
    try {
      const result = await sendRequest({
        type: "vault/fill-card",
        tabId: activeTab.value.id,
        id: cipher.id,
        expectedUrl: activeTab.value.url,
      });
      if (!result.filled) {
        showBanner("error", "No card fields found on this page.");
        return;
      }
      showBanner("info", "Filled card details.");
    } catch (err) {
      showBanner("error", err instanceof Error ? err.message : "Autofill failed on this page.");
    }
    return;
  }
  if (cipher.type === 4) {
    try {
      const result = await sendRequest({
        type: "vault/fill-identity",
        tabId: activeTab.value.id,
        id: cipher.id,
        expectedUrl: activeTab.value.url,
      });
      if (!result.filled) {
        showBanner("error", "No identity fields found on this page.");
        return;
      }
      showBanner("info", "Filled identity details.");
    } catch (err) {
      showBanner("error", err instanceof Error ? err.message : "Autofill failed on this page.");
    }
    return;
  }
  await fillMatch(cipher.id, cipher.revision);
}

function handleFillMatch(match: MatchSummary) {
  requireReprompt(
    match.reprompt,
    "Enter your master password to autofill this item.",
    () => {
      void fillMatch(match.id, match.revision);
    },
  );
}

function openDetail(id: string) {
  selectedCipherId.value = id;
  subView.value = "detail";
}

function openCreate() {
  editingCipher.value = null;
  subView.value = "create";
}

function openEdit(cipher: CipherDetail) {
  editingCipher.value = cipher;
  subView.value = "edit";
}

function openGenerator() {
  subView.value = "generator";
}

async function handleEditorSaved(saved: CipherDetail) {
  const wasEdit = subView.value === "edit";
  await Promise.all([loadMatches(), runSearch(query.value)]);
  editingCipher.value = null;
  if (wasEdit) {
    selectedCipherId.value = saved.id;
    subView.value = "detail";
  } else {
    selectedCipherId.value = null;
    subView.value = "list";
    showBanner("info", "Login saved.");
  }
}

async function handleEditorDeleted() {
  editingCipher.value = null;
  selectedCipherId.value = null;
  subView.value = "list";
  await Promise.all([loadMatches(), runSearch(query.value)]);
  showBanner("info", "Login deleted.");
}

async function copyMatchUsername(match: MatchSummary) {
  if (!match.username) {
    return;
  }
  try {
    await copyToClipboard(match.username, true);
    showBanner("info", "Username copied.");
  } catch {
    showBanner("error", "Could not copy username.");
  }
}

function handleCopyMatchPassword(match: MatchSummary) {
  requireReprompt(
    match.reprompt,
    "Enter your master password to copy this password.",
    () => {
      void copyMatchPassword(match);
    },
  );
}

function handleCopyMatchTotp(match: MatchSummary) {
  requireReprompt(
    match.reprompt,
    "Enter your master password to copy this verification code.",
    () => {
      void copyMatchTotp(match);
    },
  );
}

async function copyMatchPassword(match: MatchSummary) {
  try {
    let password: string | undefined;
    if (props.status.capabilities.canViewCipherDetail) {
      const detail = await sendRequest({ type: "vault/get-cipher", id: match.id });
      password = detail.password;
    } else if (activeTab.value) {
      const secret = await sendRequest({
        type: "vault/get-secret",
        selection: { url: activeTab.value.url, id: match.id, revision: match.revision },
      });
      password = secret.password;
    }
    if (!password) {
      showBanner("error", "Password is not available.");
      return;
    }
    await copyToClipboard(password, true);
    showBanner("info", "Password copied.");
  } catch (err) {
    showBanner("error", err instanceof Error ? err.message : "Could not copy password.");
  }
}

async function copyMatchTotp(match: MatchSummary) {
  try {
    const totp = props.status.capabilities.canViewCipherDetail
      ? await sendRequest({ type: "vault/get-cipher-totp", id: match.id })
      : activeTab.value
        ? await sendRequest({
            type: "vault/get-totp",
            selection: { url: activeTab.value.url, id: match.id, revision: match.revision },
          })
        : null;
    if (!totp) {
      showBanner("error", "Could not copy verification code.");
      return;
    }
    await copyToClipboard(totp.code, true);
    showBanner("info", "Verification code copied.");
  } catch (err) {
    showBanner("error", err instanceof Error ? err.message : "Could not copy verification code.");
  }
}

watch(query, (nextQuery) => {
  if (!props.status.capabilities.canSearchAll) {
    return;
  }
  if (searchTimer !== null) {
    clearTimeout(searchTimer);
  }
  searchTimer = setTimeout(() => {
    void runSearch(nextQuery);
  }, 120);
});

onMounted(() => {
  if (props.status.capabilities.canSearchAll) {
    void Promise.all([loadMatches(), runSearch("")]);
  } else {
    void loadMatches();
  }
});

onUnmounted(() => {
  if (bannerTimer !== null) {
    clearTimeout(bannerTimer);
  }
  if (searchTimer !== null) {
    clearTimeout(searchTimer);
  }
});
</script>

<template>
  <GeneratorView
    v-if="subView === 'generator'"
    @back="subView = 'list'"
  />

  <CipherEditorView
    v-else-if="subView === 'create'"
    mode="create"
    :initial-url="activeTab?.url"
    @cancel="subView = 'list'"
    @saved="handleEditorSaved"
  />

  <CipherEditorView
    v-else-if="subView === 'edit' && editingCipher"
    mode="edit"
    :initial-cipher="editingCipher"
    @cancel="subView = 'detail'"
    @saved="handleEditorSaved"
    @deleted="handleEditorDeleted"
  />

  <ItemDetailView
    v-else-if="subView === 'detail' && selectedCipherId"
    :cipher-id="selectedCipherId"
    :can-fill-tab="Boolean(activeTab) && matchingIds.has(selectedCipherId)"
    :has-active-tab="Boolean(activeTab)"
    :can-edit="status.capabilities.canEditVault"
    @back="
      selectedCipherId = null;
      subView = 'list';
    "
    @fill="fillFromDetail"
    @edit="openEdit"
  />

  <section v-else class="flex h-full flex-col">
    <header
      class="flex items-center justify-between gap-1.5 border-b border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-2.5"
    >
      <div class="flex min-w-0 flex-1 items-center gap-1.5">
        <BrandEmblem :size="22" class="shrink-0" />
        <AccountSwitcher
          v-if="status.capabilities.canManageAuthLocally"
          compact
          :accounts="status.accounts ?? []"
          :active-account-key="status.activeAccountKey"
          :fallback-label="status.accountLabel || status.email || 'GoVault'"
          @switch="emit('switchAccount', $event)"
          @add-account="emit('addAccount')"
        />
        <span
          v-else
          class="truncate text-[13px] font-semibold text-[var(--gv-fg)]"
          :title="status.accountLabel || 'GoVault Desktop'"
        >
          {{ status.accountLabel || "GoVault Desktop" }}
        </span>
      </div>

      <div class="flex shrink-0 items-center gap-0.5">
        <button
          v-if="status.capabilities.canEditVault"
          type="button"
          class="gv-btn-ghost px-1.5"
          title="New login"
          aria-label="New login"
          @click="openCreate"
        >
          <Plus :size="15" />
        </button>
        <button
          v-if="status.capabilities.canEditVault"
          type="button"
          class="gv-btn-ghost px-1.5"
          title="Generator"
          aria-label="Open generator"
          @click="openGenerator"
        >
          <Dices :size="14" />
        </button>
        <button
          v-if="status.capabilities.canSync"
          type="button"
          class="gv-btn-ghost px-1.5"
          :disabled="syncing"
          title="Sync vault"
          aria-label="Sync vault"
          @click="syncVault"
        >
          <RefreshCw :size="14" :class="{ 'animate-spin': syncing }" />
        </button>
        <button
          type="button"
          class="gv-btn-ghost px-1.5"
          title="Settings"
          aria-label="Open settings"
          @click="openOptionsPage"
        >
          <Settings :size="14" />
        </button>
        <button
          v-if="status.capabilities.canLockLocally"
          type="button"
          class="gv-btn-ghost px-1.5"
          title="Lock vault"
          aria-label="Lock vault"
          @click="lockVault"
        >
          <Lock :size="14" />
        </button>
      </div>
    </header>

    <div
      v-if="status.capabilities.canSearchAll"
      class="border-b border-[var(--gv-line)] bg-[var(--gv-panel)] px-3 py-2"
    >
      <div class="relative">
        <Search
          :size="14"
          class="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-[var(--gv-fg3)]"
        />
        <input
          v-model="query"
          type="search"
          placeholder="Search vault..."
          aria-label="Search vault"
          class="gv-input py-1.5 pr-7 pl-8 text-xs"
        />
        <button
          v-if="query"
          type="button"
          class="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-[var(--gv-fg3)] hover:text-[var(--gv-fg)]"
          aria-label="Clear search"
          @click="query = ''"
        >
          <X :size="13" />
        </button>
      </div>
    </div>

    <div
      v-if="banner"
      :role="banner.kind === 'error' ? 'alert' : 'status'"
      class="mx-3 mt-2.5 flex items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-xs"
      :class="
        banner.kind === 'error'
          ? 'bg-[var(--gv-danger-soft)] text-[var(--gv-danger)]'
          : 'bg-[var(--gv-success-soft)] text-[var(--gv-success)]'
      "
    >
      <span class="truncate">{{ banner.text }}</span>
      <button
        type="button"
        class="shrink-0 opacity-75 hover:opacity-100"
        aria-label="Dismiss message"
        @click="banner = null"
      >
        <X :size="12" />
      </button>
    </div>

    <div class="flex-1 overflow-y-auto p-3">
      <template v-if="!query.trim()">
        <div class="mb-3">
          <div class="mb-1.5 flex items-center justify-between px-0.5">
            <span class="text-[11px] font-semibold uppercase tracking-wide text-[var(--gv-fg2)]">
              This site
            </span>
            <span
              v-if="activeHost"
              class="max-w-[180px] truncate text-[11px] text-[var(--gv-fg3)]"
              :title="activeHost"
            >
              {{ activeHost }}
            </span>
          </div>

          <div
            v-if="!loadingMatches && matches.length === 0"
            class="rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-2.5 text-xs text-[var(--gv-fg2)]"
          >
            No matching logins for this site.
          </div>

          <ul
            v-else-if="matches.length > 0"
            class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] divide-y divide-[var(--gv-line-soft)]"
          >
            <li
              v-for="match in matches"
              :key="match.id"
              class="flex items-center gap-2 px-2.5 py-2 transition-colors hover:bg-[var(--gv-fill)]"
            >
              <button
                v-if="status.capabilities.canViewCipherDetail"
                type="button"
                class="flex min-w-0 flex-1 items-center gap-2.5 text-left"
                @click="openDetail(match.id)"
              >
                <ItemEmblem :name="match.name" :type="1" :size="28" />
                <div class="min-w-0 flex-1">
                  <div class="truncate text-[13px] font-medium text-[var(--gv-fg)]">
                    {{ match.name }}
                  </div>
                  <div class="truncate text-[11.5px] text-[var(--gv-fg2)]">
                    {{ match.username || "No username" }}
                  </div>
                </div>
              </button>
              <div v-else class="flex min-w-0 flex-1 items-center gap-2.5">
                <ItemEmblem :name="match.name" :type="1" :size="28" />
                <div class="min-w-0 flex-1">
                  <div class="truncate text-[13px] font-medium text-[var(--gv-fg)]">
                    {{ match.name }}
                  </div>
                  <div class="truncate text-[11.5px] text-[var(--gv-fg2)]">
                    {{ match.username || "No username" }}
                  </div>
                </div>
              </div>

              <div class="flex shrink-0 items-center gap-0.5">
                <button
                  type="button"
                  class="rounded-md bg-[var(--gv-accent-soft)] px-2 py-1 text-[11.5px] font-medium text-[var(--gv-accent)] transition-colors hover:bg-[var(--gv-accent)] hover:text-white"
                  :aria-label="'Fill ' + match.name"
                  @click="handleFillMatch(match)"
                >
                  <span class="inline-flex items-center gap-1">
                    <Wand2 :size="12" />
                    <span>Fill</span>
                  </span>
                </button>
                <button
                  v-if="match.username"
                  type="button"
                  class="gv-btn-ghost px-1.5"
                  title="Copy username"
                  :aria-label="'Copy username for ' + match.name"
                  @click="copyMatchUsername(match)"
                >
                  <User :size="13" />
                </button>
                <button
                  type="button"
                  class="gv-btn-ghost px-1.5"
                  title="Copy password"
                  :aria-label="'Copy password for ' + match.name"
                  @click="handleCopyMatchPassword(match)"
                >
                  <KeyRound :size="13" />
                </button>
                <button
                  v-if="match.hasTotp"
                  type="button"
                  class="gv-btn-ghost px-1.5 text-[var(--gv-accent)]"
                  title="Copy TOTP code"
                  :aria-label="'Copy TOTP for ' + match.name"
                  @click="handleCopyMatchTotp(match)"
                >
                  <ShieldCheck :size="13" />
                </button>
              </div>
            </li>
          </ul>
        </div>
      </template>

      <div v-if="status.capabilities.canSearchAll">
        <div class="mb-1.5 flex items-center justify-between px-0.5">
          <span class="text-[11px] font-semibold uppercase tracking-wide text-[var(--gv-fg2)]">
            {{ query.trim() ? "Search results" : "All items" }}
          </span>
          <span class="text-[11px] text-[var(--gv-fg3)]">{{ items.length }}</span>
        </div>

        <div
          v-if="items.length === 0"
          class="rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-3 text-center text-xs text-[var(--gv-fg2)]"
        >
          {{ query.trim() ? "No items match your search." : "Your vault is empty." }}
        </div>

        <ul
          v-else
          class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] divide-y divide-[var(--gv-line-soft)]"
        >
          <li v-for="item in items" :key="item.id">
            <button
              type="button"
              class="flex w-full items-center gap-2.5 px-2.5 py-2 text-left transition-colors hover:bg-[var(--gv-fill)]"
              @click="openDetail(item.id)"
            >
              <ItemEmblem :name="item.name" :type="item.type" :size="26" />
              <div class="min-w-0 flex-1">
                <div class="flex items-center gap-1">
                  <span class="truncate text-[13px] font-medium text-[var(--gv-fg)]">
                    {{ item.name }}
                  </span>
                  <Star
                    v-if="item.favorite"
                    :size="11"
                    class="shrink-0 fill-[var(--gv-star)] text-[var(--gv-star)]"
                  />
                </div>
                <div v-if="item.subtitle" class="truncate text-[11.5px] text-[var(--gv-fg2)]">
                  {{ item.subtitle }}
                </div>
              </div>
              <ShieldCheck
                v-if="item.hasTotp"
                :size="13"
                class="shrink-0 text-[var(--gv-accent)]"
                title="Has TOTP"
              />
            </button>
          </li>
        </ul>
      </div>
    </div>

    <RepromptDialog
      :open="repromptOpen"
      :action-label="repromptLabel"
      @verified="handleRepromptVerified"
      @cancel="handleRepromptCancel"
    />
  </section>
</template>
