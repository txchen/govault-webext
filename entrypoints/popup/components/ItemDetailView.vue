<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import {
  ArrowLeft,
  Check,
  Copy,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Loader2,
  Pencil,
  Star,
  Wand2,
} from "lucide-vue-next";
import type { CipherDetail, TotpCode } from "../../../src/core/backend/types";
import ItemEmblem from "../../../src/ui/ItemEmblem.vue";
import { copyToClipboard, sendRequest } from "../../../src/ui/runtime";
import RepromptDialog from "./RepromptDialog.vue";

const props = defineProps<{
  cipherId: string;
  canFillTab?: boolean;
  hasActiveTab?: boolean;
  canEdit?: boolean;
}>();

const emit = defineEmits<{
  back: [];
  fill: [cipher: CipherDetail];
  edit: [cipher: CipherDetail];
}>();

const cipher = ref<CipherDetail | null>(null);
const loading = ref(true);
const errorMessage = ref("");
const revealPassword = ref(false);
const revealCardNumber = ref(false);
const revealCardCode = ref(false);
const revealNotes = ref(false);
const copiedField = ref<string | null>(null);

const repromptVerified = ref(false);
const repromptOpen = ref(false);
const repromptLabel = ref("");
let pendingRepromptAction: (() => void) | null = null;

const totp = ref<TotpCode | null>(null);
const totpError = ref("");
const nowSeconds = ref(Math.floor(Date.now() / 1000));
let tickTimer: ReturnType<typeof setInterval> | null = null;
let copyResetTimer: ReturnType<typeof setTimeout> | null = null;
let unmounted = false;

const isLogin = computed(() => cipher.value?.type === 1);
const isCard = computed(() => cipher.value?.type === 3);
const isIdentity = computed(() => cipher.value?.type === 4);
const isPasswordHidden = computed(() => cipher.value?.passwordHidden === true);
const isRepromptLocked = computed(() => Boolean(cipher.value?.reprompt && !repromptVerified.value));

const showFillButton = computed(() => {
  if (!cipher.value) {
    return false;
  }
  if (isLogin.value) {
    return Boolean(props.canFillTab);
  }
  if (isCard.value) {
    return Boolean(props.hasActiveTab && cipher.value.card);
  }
  if (isIdentity.value) {
    return Boolean(props.hasActiveTab && cipher.value.identity);
  }
  return false;
});

const formattedCardExp = computed(() => {
  const card = cipher.value?.card;
  if (!card?.expMonth && !card?.expYear) {
    return "";
  }
  const month = card.expMonth ? card.expMonth.padStart(2, "0") : "--";
  const year = card.expYear ? card.expYear.slice(-2) : "--";
  return `${month}/${year}`;
});

const maskedCardNumber = computed(() => {
  const raw = cipher.value?.card?.number ?? "";
  const digits = raw.replace(/\s+/g, "");
  if (digits.length <= 4) {
    return "••••";
  }
  return `•••• •••• •••• ${digits.slice(-4)}`;
});

const identityFullName = computed(() => {
  const id = cipher.value?.identity;
  if (!id) {
    return "";
  }
  return [id.firstName, id.middleName, id.lastName].filter(Boolean).join(" ");
});

const identityFields = computed(() => {
  const id = cipher.value?.identity;
  if (!id) {
    return [];
  }
  const rows: Array<{ key: string; label: string; value: string }> = [];
  if (identityFullName.value) rows.push({ key: "name", label: "Name", value: identityFullName.value });
  if (id.email) rows.push({ key: "email", label: "Email", value: id.email });
  if (id.phone) rows.push({ key: "phone", label: "Phone", value: id.phone });
  if (id.company) rows.push({ key: "company", label: "Company", value: id.company });
  if (id.username) rows.push({ key: "id-user", label: "Username", value: id.username });
  if (id.address1) rows.push({ key: "address1", label: "Address 1", value: id.address1 });
  if (id.address2) rows.push({ key: "address2", label: "Address 2", value: id.address2 });
  if (id.city) rows.push({ key: "city", label: "City", value: id.city });
  if (id.state) rows.push({ key: "state", label: "State / Province", value: id.state });
  if (id.postalCode) rows.push({ key: "postalCode", label: "Postal code", value: id.postalCode });
  if (id.country) rows.push({ key: "country", label: "Country", value: id.country });
  return rows;
});

const totpSecondsLeft = computed(() => {
  if (!totp.value) {
    return 0;
  }
  return Math.max(0, totp.value.expiresAt - nowSeconds.value);
});

const formattedTotp = computed(() => {
  const code = totp.value?.code ?? "";
  if (code.length === 6) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  if (code.length === 8) {
    return `${code.slice(0, 4)} ${code.slice(4)}`;
  }
  return code;
});

function requireReprompt(label: string, action: () => void) {
  if (!cipher.value?.reprompt || repromptVerified.value) {
    action();
    return;
  }
  repromptLabel.value = label;
  pendingRepromptAction = action;
  repromptOpen.value = true;
}

function handleRepromptVerified() {
  repromptVerified.value = true;
  repromptOpen.value = false;
  const current = cipher.value;
  if (current?.hasTotp && !current.passwordHidden && !totp.value) {
    void refreshTotp(current.id).then(() => {
      if (!unmounted && props.cipherId === current.id) {
        startTotpTicker(current.id);
      }
    });
  }
  const action = pendingRepromptAction;
  pendingRepromptAction = null;
  action?.();
}

function revealTotp() {
  requireReprompt("Enter your master password to view this verification code.", () => {});
}

function copyTotpCode() {
  const current = cipher.value;
  if (!current) {
    return;
  }
  requireReprompt("Enter your master password to copy this verification code.", () => {
    void (async () => {
      if (!totp.value) {
        await refreshTotp(current.id);
      }
      if (totp.value) {
        await copyField("totp", totp.value.code);
      }
    })();
  });
}

function toggleNotesReveal() {
  if (revealNotes.value) {
    revealNotes.value = false;
    return;
  }
  requireReprompt("Enter your master password to view notes.", () => {
    revealNotes.value = true;
  });
}

function handleRepromptCancel() {
  repromptOpen.value = false;
  pendingRepromptAction = null;
}

function togglePasswordReveal() {
  if (revealPassword.value) {
    revealPassword.value = false;
    return;
  }
  requireReprompt("Enter your master password to reveal this password.", () => {
    revealPassword.value = true;
  });
}

function toggleCardNumberReveal() {
  if (revealCardNumber.value) {
    revealCardNumber.value = false;
    return;
  }
  requireReprompt("Enter your master password to reveal this card number.", () => {
    revealCardNumber.value = true;
  });
}

function toggleCardCodeReveal() {
  if (revealCardCode.value) {
    revealCardCode.value = false;
    return;
  }
  requireReprompt("Enter your master password to reveal this security code.", () => {
    revealCardCode.value = true;
  });
}

function handleFill() {
  if (!cipher.value) {
    return;
  }
  const target = cipher.value;
  requireReprompt("Enter your master password to autofill this item.", () => {
    emit("fill", target);
  });
}

function handleEdit() {
  if (!cipher.value) {
    return;
  }
  const target = cipher.value;
  requireReprompt("Enter your master password to edit this item.", () => {
    emit("edit", target);
  });
}

async function refreshTotp(id: string) {
  totpError.value = "";
  try {
    const next = await sendRequest({ type: "vault/get-cipher-totp", id });
    if (unmounted || props.cipherId !== id) {
      return;
    }
    totp.value = next;
    nowSeconds.value = Math.floor(Date.now() / 1000);
  } catch (err) {
    if (unmounted || props.cipherId !== id) {
      return;
    }
    totp.value = null;
    totpError.value = err instanceof Error ? err.message : "Could not generate TOTP.";
  }
}

function startTotpTicker(id: string) {
  stopTotpTicker();
  tickTimer = setInterval(() => {
    const current = Math.floor(Date.now() / 1000);
    nowSeconds.value = current;
    if (totp.value && current >= totp.value.expiresAt) {
      void refreshTotp(id);
    }
  }, 1000);
}

function stopTotpTicker() {
  if (tickTimer !== null) {
    clearInterval(tickTimer);
    tickTimer = null;
  }
}

async function loadCipher(id: string) {
  loading.value = true;
  errorMessage.value = "";
  revealPassword.value = false;
  revealCardNumber.value = false;
  revealCardCode.value = false;
  revealNotes.value = false;
  repromptVerified.value = false;
  repromptOpen.value = false;
  pendingRepromptAction = null;
  totp.value = null;
  stopTotpTicker();

  try {
    const detail = await sendRequest({ type: "vault/get-cipher", id });
    if (unmounted || props.cipherId !== id) {
      return;
    }
    cipher.value = detail;
    if (detail.hasTotp && !detail.passwordHidden && !detail.reprompt) {
      await refreshTotp(id);
      if (unmounted || props.cipherId !== id) {
        return;
      }
      startTotpTicker(id);
    }
  } catch (err) {
    if (unmounted || props.cipherId !== id) {
      return;
    }
    errorMessage.value = err instanceof Error ? err.message : "Could not load item.";
  } finally {
    if (!unmounted && props.cipherId === id) {
      loading.value = false;
    }
  }
}

async function copyField(field: string, value: string) {
  try {
    await copyToClipboard(value, true);
    if (unmounted) {
      return;
    }
    copiedField.value = field;
    if (copyResetTimer !== null) {
      clearTimeout(copyResetTimer);
    }
    copyResetTimer = setTimeout(() => {
      copiedField.value = null;
    }, 1500);
  } catch {
    if (!unmounted) {
      errorMessage.value = "Could not copy to clipboard.";
    }
  }
}

function copyProtectedField(field: string, value: string, label: string) {
  requireReprompt(label, () => {
    void copyField(field, value);
  });
}

watch(
  () => props.cipherId,
  (id) => {
    void loadCipher(id);
  },
);

onMounted(() => {
  void loadCipher(props.cipherId);
});

onUnmounted(() => {
  unmounted = true;
  stopTotpTicker();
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
        aria-label="Back to list"
        @click="emit('back')"
      >
        <ArrowLeft :size="15" />
      </button>
      <ItemEmblem v-if="cipher" :name="cipher.name" :type="cipher.type" :size="24" />
      <h2 class="min-w-0 flex-1 truncate text-sm font-semibold text-[var(--gv-fg)]">
        {{ cipher?.name || "Item details" }}
      </h2>
      <Star
        v-if="cipher?.favorite"
        :size="14"
        class="shrink-0 fill-[var(--gv-star)] text-[var(--gv-star)]"
        aria-label="Favorite"
      />
      <button
        v-if="canEdit && cipher && isLogin && !isPasswordHidden"
        type="button"
        class="gv-btn-ghost shrink-0 px-1.5"
        title="Edit login"
        aria-label="Edit login"
        @click="handleEdit"
      >
        <Pencil :size="14" />
      </button>
    </header>

    <div class="flex-1 overflow-y-auto p-3">
      <div v-if="loading" class="flex items-center justify-center py-10 text-[var(--gv-fg2)]">
        <Loader2 :size="18" class="animate-spin" />
      </div>

      <div
        v-else-if="errorMessage"
        role="alert"
        class="rounded-lg bg-[var(--gv-danger-soft)] p-3 text-xs text-[var(--gv-danger)]"
      >
        {{ errorMessage }}
      </div>

      <div v-else-if="cipher" class="flex flex-col gap-2.5">
        <button
          v-if="showFillButton"
          type="button"
          class="gv-btn-primary w-full"
          @click="handleFill"
        >
          <Wand2 :size="14" />
          <span>Fill on this site</span>
        </button>

        <div
          v-if="isLogin"
          class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)]"
        >
          <div v-if="cipher.username" class="flex items-center justify-between gap-2 px-3 py-2">
            <div class="min-w-0">
              <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Username</div>
              <div class="truncate text-[13px] text-[var(--gv-fg)]">{{ cipher.username }}</div>
            </div>
            <button
              type="button"
              class="gv-btn-ghost shrink-0"
              aria-label="Copy username"
              @click="copyField('username', cipher.username)"
            >
              <Check v-if="copiedField === 'username'" :size="14" class="text-[var(--gv-success)]" />
              <Copy v-else :size="14" />
            </button>
          </div>

          <div
            v-if="cipher.username && (cipher.password !== undefined || isPasswordHidden)"
            role="separator"
            class="h-px w-full bg-[var(--gv-line-soft)]"
          />

          <div
            v-if="cipher.password !== undefined || isPasswordHidden"
            class="flex items-center justify-between gap-2 px-3 py-2"
          >
            <div class="min-w-0 flex-1">
              <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Password</div>
              <div v-if="isPasswordHidden" class="text-xs italic text-[var(--gv-fg3)]">
                Hidden by policy
              </div>
              <div v-else class="gv-mono truncate text-[13px] text-[var(--gv-fg)]">
                {{ revealPassword ? cipher.password : "••••••••••••" }}
              </div>
            </div>
            <div v-if="!isPasswordHidden && cipher.password" class="flex shrink-0 items-center gap-0.5">
              <button
                type="button"
                class="gv-btn-ghost px-1.5"
                :aria-label="revealPassword ? 'Hide password' : 'Reveal password'"
                @click="togglePasswordReveal"
              >
                <EyeOff v-if="revealPassword" :size="14" />
                <Eye v-else :size="14" />
              </button>
              <button
                type="button"
                class="gv-btn-ghost px-1.5"
                aria-label="Copy password"
                @click="
                  copyProtectedField(
                    'password',
                    cipher.password,
                    'Enter your master password to copy this password.',
                  )
                "
              >
                <Check v-if="copiedField === 'password'" :size="14" class="text-[var(--gv-success)]" />
                <Copy v-else :size="14" />
              </button>
            </div>
          </div>

          <div v-if="cipher.hasTotp && !isPasswordHidden" role="separator" class="h-px w-full bg-[var(--gv-line-soft)]" />

          <div v-if="cipher.hasTotp && !isPasswordHidden" class="flex items-center justify-between gap-2 px-3 py-2">
            <div class="min-w-0">
              <div class="text-[11px] font-medium text-[var(--gv-fg2)]">
                Verification code (TOTP)
              </div>
              <div v-if="isRepromptLocked" class="gv-mono text-base font-semibold tracking-wider text-[var(--gv-fg2)]">
                ••• •••
              </div>
              <div v-else-if="totpError" class="text-xs text-[var(--gv-danger)]">{{ totpError }}</div>
              <div v-else-if="totp" class="flex items-baseline gap-2">
                <span
                  data-testid="totp-code"
                  class="gv-mono text-base font-semibold tracking-wider text-[var(--gv-accent)]"
                >
                  {{ formattedTotp }}
                </span>
                <span
                  data-testid="totp-countdown"
                  class="rounded bg-[var(--gv-inset)] px-1.5 py-0.5 text-[11px] font-medium tabular-nums"
                  :class="totpSecondsLeft <= 5 ? 'text-[var(--gv-danger)]' : 'text-[var(--gv-fg2)]'"
                >
                  {{ totpSecondsLeft }}s
                </span>
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-0.5">
              <button
                v-if="isRepromptLocked"
                type="button"
                class="gv-btn-ghost px-1.5"
                aria-label="Reveal TOTP code"
                @click="revealTotp"
              >
                <Eye :size="14" />
              </button>
              <button
                v-if="isRepromptLocked || totp"
                type="button"
                class="gv-btn-ghost px-1.5"
                aria-label="Copy TOTP code"
                @click="copyTotpCode"
              >
                <Check v-if="copiedField === 'totp'" :size="14" class="text-[var(--gv-success)]" />
                <Copy v-else :size="14" />
              </button>
            </div>
          </div>
        </div>

        <div
          v-if="isCard && cipher.card"
          class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] divide-y divide-[var(--gv-line-soft)]"
        >
          <div v-if="cipher.card.cardholderName" class="flex items-center justify-between gap-2 px-3 py-2">
            <div class="min-w-0">
              <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Cardholder name</div>
              <div class="truncate text-[13px] text-[var(--gv-fg)]">
                {{ cipher.card.cardholderName }}
              </div>
            </div>
            <button
              type="button"
              class="gv-btn-ghost shrink-0"
              aria-label="Copy cardholder name"
              @click="copyField('cardholderName', cipher.card.cardholderName)"
            >
              <Check v-if="copiedField === 'cardholderName'" :size="14" class="text-[var(--gv-success)]" />
              <Copy v-else :size="14" />
            </button>
          </div>

          <div v-if="cipher.card.brand" class="px-3 py-2">
            <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Brand</div>
            <div class="truncate text-[13px] text-[var(--gv-fg)]">{{ cipher.card.brand }}</div>
          </div>

          <div v-if="cipher.card.number" class="flex items-center justify-between gap-2 px-3 py-2">
            <div class="min-w-0 flex-1">
              <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Card number</div>
              <div class="gv-mono truncate text-[13px] text-[var(--gv-fg)]">
                {{ revealCardNumber ? cipher.card.number : maskedCardNumber }}
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-0.5">
              <button
                type="button"
                class="gv-btn-ghost px-1.5"
                :aria-label="revealCardNumber ? 'Hide card number' : 'Reveal card number'"
                @click="toggleCardNumberReveal"
              >
                <EyeOff v-if="revealCardNumber" :size="14" />
                <Eye v-else :size="14" />
              </button>
              <button
                type="button"
                class="gv-btn-ghost px-1.5"
                aria-label="Copy card number"
                @click="
                  copyProtectedField(
                    'cardNumber',
                    cipher.card.number,
                    'Enter your master password to copy this card number.',
                  )
                "
              >
                <Check v-if="copiedField === 'cardNumber'" :size="14" class="text-[var(--gv-success)]" />
                <Copy v-else :size="14" />
              </button>
            </div>
          </div>

          <div v-if="formattedCardExp" class="px-3 py-2">
            <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Expiration</div>
            <div class="gv-mono text-[13px] text-[var(--gv-fg)]">{{ formattedCardExp }}</div>
          </div>

          <div v-if="cipher.card.code" class="flex items-center justify-between gap-2 px-3 py-2">
            <div class="min-w-0 flex-1">
              <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Security code</div>
              <div class="gv-mono truncate text-[13px] text-[var(--gv-fg)]">
                {{ revealCardCode ? cipher.card.code : "•••" }}
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-0.5">
              <button
                type="button"
                class="gv-btn-ghost px-1.5"
                :aria-label="revealCardCode ? 'Hide security code' : 'Reveal security code'"
                @click="toggleCardCodeReveal"
              >
                <EyeOff v-if="revealCardCode" :size="14" />
                <Eye v-else :size="14" />
              </button>
              <button
                type="button"
                class="gv-btn-ghost px-1.5"
                aria-label="Copy security code"
                @click="
                  copyProtectedField(
                    'cardCode',
                    cipher.card.code,
                    'Enter your master password to copy this security code.',
                  )
                "
              >
                <Check v-if="copiedField === 'cardCode'" :size="14" class="text-[var(--gv-success)]" />
                <Copy v-else :size="14" />
              </button>
            </div>
          </div>
        </div>

        <div
          v-if="isIdentity && identityFields.length > 0"
          class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] divide-y divide-[var(--gv-line-soft)]"
        >
          <div
            v-for="row in identityFields"
            :key="row.key"
            class="flex items-center justify-between gap-2 px-3 py-2"
          >
            <div class="min-w-0">
              <div class="text-[11px] font-medium text-[var(--gv-fg2)]">{{ row.label }}</div>
              <div class="truncate text-[13px] text-[var(--gv-fg)]">{{ row.value }}</div>
            </div>
            <button
              type="button"
              class="gv-btn-ghost shrink-0"
              :aria-label="'Copy ' + row.label"
              @click="copyField(row.key, row.value)"
            >
              <Check v-if="copiedField === row.key" :size="14" class="text-[var(--gv-success)]" />
              <Copy v-else :size="14" />
            </button>
          </div>
        </div>

        <div
          v-if="isLogin && cipher.passkeys && cipher.passkeys.length > 0"
          data-testid="passkey-section"
          class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-2"
        >
          <div class="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-[var(--gv-fg2)]">
            <KeyRound :size="12" class="text-[var(--gv-accent)]" />
            <span>{{ cipher.passkeys.length === 1 ? "Passkey" : `Passkeys (${cipher.passkeys.length})` }}</span>
          </div>
          <ul class="flex flex-col gap-1">
            <li
              v-for="pk in cipher.passkeys"
              :key="pk.credentialId"
              class="flex items-center justify-between gap-2 text-xs text-[var(--gv-fg)]"
            >
              <span class="truncate font-medium">{{ pk.rpId }}</span>
              <span v-if="pk.userName" class="truncate text-[var(--gv-fg2)]">{{ pk.userName }}</span>
            </li>
          </ul>
        </div>

        <div
          v-if="cipher.uris.length > 0"
          class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-2"
        >
          <div class="mb-1 text-[11px] font-medium text-[var(--gv-fg2)]">Websites</div>
          <ul class="flex flex-col gap-1">
            <li
              v-for="(entry, index) in cipher.uris"
              :key="index"
              class="flex items-center gap-1.5 text-xs text-[var(--gv-fg)]"
            >
              <Globe :size="12" class="shrink-0 text-[var(--gv-fg3)]" />
              <span class="truncate">{{ entry.uri }}</span>
            </li>
          </ul>
        </div>

        <div
          v-if="cipher.notes"
          class="overflow-hidden rounded-lg border border-[var(--gv-line)] bg-[var(--gv-surface)] px-3 py-2"
        >
          <div class="mb-1 flex items-center justify-between gap-2">
            <div class="text-[11px] font-medium text-[var(--gv-fg2)]">Notes</div>
            <button
              v-if="cipher.reprompt"
              type="button"
              class="gv-btn-ghost px-1.5"
              :aria-label="revealNotes ? 'Hide notes' : 'Reveal notes'"
              @click="toggleNotesReveal"
            >
              <EyeOff v-if="revealNotes" :size="14" />
              <Eye v-else :size="14" />
            </button>
          </div>
          <p
            v-if="cipher.reprompt && !revealNotes"
            class="gv-mono text-xs text-[var(--gv-fg2)]"
          >
            ••••••••••••
          </p>
          <p v-else class="whitespace-pre-wrap break-words text-xs text-[var(--gv-fg)]">
            {{ cipher.notes }}
          </p>
        </div>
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
