<script setup lang="ts">
import { computed, ref } from "vue";
import { ArrowLeft, Eye, EyeOff, Loader2, ShieldCheck } from "lucide-vue-next";
import { Separator } from "reka-ui";
import type { TwoFactorChallenge, TwoFactorProvider } from "../../../src/core/api/client";
import type { ServerEndpointInput, ServerPreset } from "../../../src/core/api/endpoints";
import type { AccountSummary, BackendStatus } from "../../../src/core/backend/types";
import BrandEmblem from "../../../src/ui/BrandEmblem.vue";
import { sendRequest } from "../../../src/ui/runtime";
import AccountSwitcher from "./AccountSwitcher.vue";

const props = withDefaults(
  defineProps<{
    accounts?: AccountSummary[];
    activeAccountKey?: string;
    canCancel?: boolean;
  }>(),
  {
    accounts: () => [],
    canCancel: false,
  },
);

const emit = defineEmits<{
  authenticated: [status: BackendStatus];
  cancel: [];
  switchAccount: [accountKey: string];
}>();

const PROVIDER_AUTHENTICATOR: TwoFactorProvider = 0;
const PROVIDER_EMAIL: TwoFactorProvider = 1;

type Step = "credentials" | "two_factor" | "new_device";

const step = ref<Step>("credentials");
const serverPreset = ref<ServerPreset>("us");
const serverUrl = ref("");
const email = ref("");
const masterPassword = ref("");
const showPassword = ref(false);

const twoFactorChallenge = ref<TwoFactorChallenge | null>(null);
const selectedProvider = ref<TwoFactorProvider>(PROVIDER_AUTHENTICATOR);
const twoFactorCode = ref("");
const rememberDevice = ref(false);

const newDeviceMessage = ref("");
const newDeviceOtp = ref("");

const busy = ref(false);
const resending = ref(false);
const errorMessage = ref("");
const infoMessage = ref("");

const supportedProviders = computed<TwoFactorProvider[]>(() => {
  const list = twoFactorChallenge.value?.supportedProviders ?? [];
  return list.length > 0 ? list : [PROVIDER_AUTHENTICATOR];
});

function buildServerInput(): ServerEndpointInput {
  return serverPreset.value === "self-hosted"
    ? { preset: "self-hosted", serverUrl: serverUrl.value.trim() }
    : { preset: serverPreset.value };
}

function providerLabel(provider: TwoFactorProvider): string {
  return provider === PROVIDER_EMAIL ? "Email" : "Authenticator";
}

function resetToCredentials() {
  step.value = "credentials";
  twoFactorChallenge.value = null;
  twoFactorCode.value = "";
  newDeviceOtp.value = "";
  errorMessage.value = "";
  infoMessage.value = "";
}

async function submitLogin() {
  errorMessage.value = "";
  infoMessage.value = "";

  if (!email.value.trim() || !masterPassword.value) {
    errorMessage.value = "Enter your email and master password.";
    return;
  }
  if (serverPreset.value === "self-hosted" && !serverUrl.value.trim()) {
    errorMessage.value = "Enter your server URL.";
    return;
  }

  busy.value = true;
  try {
    const result = await sendRequest({
      type: "vault/login",
      input: {
        server: buildServerInput(),
        email: email.value.trim(),
        masterPassword: masterPassword.value,
        ...(step.value === "two_factor"
          ? {
              twoFactor: {
                provider: selectedProvider.value,
                token: twoFactorCode.value.trim(),
                remember: rememberDevice.value,
              },
            }
          : {}),
        ...(step.value === "new_device"
          ? {
              newDeviceOtp: newDeviceOtp.value.trim(),
            }
          : {}),
      },
    });

    if (result.status === "authenticated") {
      masterPassword.value = "";
      twoFactorCode.value = "";
      newDeviceOtp.value = "";
      emit("authenticated", result.backendStatus);
      return;
    }

    if (result.status === "two_factor_required") {
      twoFactorChallenge.value = result.challenge;
      const firstProvider = result.challenge.supportedProviders[0] ?? PROVIDER_AUTHENTICATOR;
      if (
        step.value !== "two_factor" ||
        !result.challenge.supportedProviders.includes(selectedProvider.value)
      ) {
        selectedProvider.value = firstProvider;
      }
      twoFactorCode.value = "";
      step.value = "two_factor";
      if (result.message) {
        errorMessage.value = result.message;
      }
      return;
    }

    if (result.status === "new_device_required") {
      newDeviceMessage.value = result.message;
      newDeviceOtp.value = "";
      step.value = "new_device";
    }
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Sign in failed.";
  } finally {
    busy.value = false;
  }
}

async function sendEmailTwoFactor() {
  errorMessage.value = "";
  infoMessage.value = "";
  resending.value = true;
  try {
    await sendRequest({
      type: "vault/send-email-two-factor",
      input: {
        server: buildServerInput(),
        email: email.value.trim(),
        masterPassword: masterPassword.value,
      },
    });
    infoMessage.value = "Verification code sent to your email.";
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Could not send email code.";
  } finally {
    resending.value = false;
  }
}

async function resendNewDeviceCode() {
  errorMessage.value = "";
  infoMessage.value = "";
  resending.value = true;
  try {
    await sendRequest({
      type: "vault/resend-new-device-otp",
      input: {
        server: buildServerInput(),
        email: email.value.trim(),
        masterPassword: masterPassword.value,
      },
    });
    infoMessage.value = "A new verification code was sent to your email.";
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : "Could not resend code.";
  } finally {
    resending.value = false;
  }
}
</script>

<template>
  <section class="flex flex-1 flex-col overflow-y-auto p-4">
    <header class="flex items-center justify-between gap-2.5">
      <div class="flex min-w-0 items-center gap-2.5">
        <BrandEmblem :size="28" class="shrink-0" />
        <div class="min-w-0">
          <h1 class="text-sm font-semibold tracking-tight text-[var(--gv-fg)]">GoVault</h1>
          <p class="truncate text-[11.5px] text-[var(--gv-fg2)]">
            {{
              step === "two_factor"
                ? "Two-step verification"
                : step === "new_device"
                  ? "New device verification"
                  : props.canCancel
                    ? "Add another account"
                    : "Sign in to your vault"
            }}
          </p>
        </div>
      </div>

      <button
        v-if="props.canCancel"
        type="button"
        class="gv-btn-ghost shrink-0"
        @click="emit('cancel')"
      >
        <ArrowLeft :size="13" />
        <span>Back</span>
      </button>
    </header>

    <div v-if="props.accounts.length > 0" class="mt-3">
      <AccountSwitcher
        hide-add
        :accounts="props.accounts"
        :active-account-key="props.activeAccountKey"
        @switch="emit('switchAccount', $event)"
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

    <div
      v-if="infoMessage"
      role="status"
      class="mb-3 rounded-lg bg-[var(--gv-success-soft)] px-2.5 py-2 text-xs text-[var(--gv-success)]"
    >
      {{ infoMessage }}
    </div>

    <form v-if="step === 'credentials'" class="flex flex-col gap-3" @submit.prevent="submitLogin">
      <div>
        <label for="gv-server" class="mb-1 block text-xs font-medium text-[var(--gv-fg2)]">
          Server
        </label>
        <select id="gv-server" v-model="serverPreset" class="gv-input">
          <option value="us">Cloud (US)</option>
          <option value="eu">Cloud (EU)</option>
          <option value="self-hosted">Self-hosted</option>
        </select>
      </div>

      <div v-if="serverPreset === 'self-hosted'">
        <label for="gv-server-url" class="mb-1 block text-xs font-medium text-[var(--gv-fg2)]">
          Server URL
        </label>
        <input
          id="gv-server-url"
          v-model="serverUrl"
          type="url"
          placeholder="https://vault.example.com"
          autocomplete="url"
          class="gv-input"
          required
        />
      </div>

      <div>
        <label for="gv-email" class="mb-1 block text-xs font-medium text-[var(--gv-fg2)]">
          Email
        </label>
        <input
          id="gv-email"
          v-model="email"
          type="email"
          placeholder="you@example.com"
          autocomplete="username"
          class="gv-input"
          required
        />
      </div>

      <div>
        <label for="gv-password" class="mb-1 block text-xs font-medium text-[var(--gv-fg2)]">
          Master password
        </label>
        <div class="relative">
          <input
            id="gv-password"
            v-model="masterPassword"
            :type="showPassword ? 'text' : 'password'"
            autocomplete="current-password"
            class="gv-input pr-9"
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

      <button type="submit" class="gv-btn-primary mt-1 w-full" :disabled="busy">
        <Loader2 v-if="busy" :size="15" class="animate-spin" />
        <span>{{ busy ? "Signing in..." : "Sign in" }}</span>
      </button>
    </form>

    <form v-else-if="step === 'two_factor'" class="flex flex-col gap-3" @submit.prevent="submitLogin">
      <div
        v-if="supportedProviders.length > 1"
        class="grid grid-cols-2 gap-1 rounded-lg bg-[var(--gv-inset)] p-1"
      >
        <button
          v-for="provider in supportedProviders"
          :key="provider"
          type="button"
          class="rounded-md px-2 py-1 text-xs font-medium transition-colors"
          :class="
            selectedProvider === provider
              ? 'bg-[var(--gv-surface)] text-[var(--gv-fg)] shadow-xs'
              : 'text-[var(--gv-fg2)] hover:text-[var(--gv-fg)]'
          "
          @click="selectedProvider = provider"
        >
          {{ providerLabel(provider) }}
        </button>
      </div>

      <p class="text-xs text-[var(--gv-fg2)]">
        <template v-if="selectedProvider === PROVIDER_EMAIL">
          Enter the verification code sent to
          <span class="font-medium text-[var(--gv-fg)]">
            {{ twoFactorChallenge?.emailHint || email }}
          </span>.
        </template>
        <template v-else>
          Enter the 6-digit code from your authenticator app.
        </template>
      </p>

      <div>
        <label for="gv-2fa-code" class="mb-1 block text-xs font-medium text-[var(--gv-fg2)]">
          Verification code
        </label>
        <input
          id="gv-2fa-code"
          v-model="twoFactorCode"
          type="text"
          inputmode="numeric"
          autocomplete="one-time-code"
          placeholder="123456"
          class="gv-input gv-mono tracking-wider"
          required
        />
      </div>

      <label class="flex cursor-pointer items-center gap-2 text-xs text-[var(--gv-fg2)]">
        <input v-model="rememberDevice" type="checkbox" class="rounded accent-[var(--gv-accent)]" />
        <span>Remember this device</span>
      </label>

      <div class="flex items-center justify-between gap-2 pt-1">
        <button type="button" class="gv-btn-ghost" @click="resetToCredentials">
          <ArrowLeft :size="14" />
          <span>Back</span>
        </button>
        <button
          v-if="selectedProvider === PROVIDER_EMAIL"
          type="button"
          class="gv-btn-ghost"
          :disabled="resending"
          @click="sendEmailTwoFactor"
        >
          {{ resending ? "Sending..." : "Send email code" }}
        </button>
      </div>

      <button type="submit" class="gv-btn-primary w-full" :disabled="busy || !twoFactorCode.trim()">
        <Loader2 v-if="busy" :size="15" class="animate-spin" />
        <ShieldCheck v-else :size="15" />
        <span>{{ busy ? "Verifying..." : "Verify" }}</span>
      </button>
    </form>

    <form v-else class="flex flex-col gap-3" @submit.prevent="submitLogin">
      <p class="text-xs text-[var(--gv-fg2)]">
        {{ newDeviceMessage || "Enter the verification code sent to your email address." }}
      </p>

      <div>
        <label for="gv-new-device-otp" class="mb-1 block text-xs font-medium text-[var(--gv-fg2)]">
          Email verification code
        </label>
        <input
          id="gv-new-device-otp"
          v-model="newDeviceOtp"
          type="text"
          inputmode="numeric"
          autocomplete="one-time-code"
          placeholder="12345678"
          class="gv-input gv-mono tracking-wider"
          required
        />
      </div>

      <div class="flex items-center justify-between gap-2">
        <button type="button" class="gv-btn-ghost" @click="resetToCredentials">
          <ArrowLeft :size="14" />
          <span>Back</span>
        </button>
        <button
          type="button"
          class="gv-btn-ghost"
          :disabled="resending"
          @click="resendNewDeviceCode"
        >
          {{ resending ? "Sending..." : "Resend code" }}
        </button>
      </div>

      <button type="submit" class="gv-btn-primary w-full" :disabled="busy || !newDeviceOtp.trim()">
        <Loader2 v-if="busy" :size="15" class="animate-spin" />
        <span>{{ busy ? "Verifying..." : "Verify device" }}</span>
      </button>
    </form>
  </section>
</template>
