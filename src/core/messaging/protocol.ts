import { ApiError } from "../api/client";
import type { BackendManager } from "../backend/manager";
import { NativeBridgeError } from "../backend/native-bridge";
import {
  BackendError,
  type LoginInput,
  type StandaloneBackend,
  type StandaloneLoginResult,
  type VerificationChallengeInput,
} from "../backend/standalone";
import type {
  BackendMode,
  BackendStatus,
  CipherCard,
  CipherDetail,
  CipherIdentity,
  CipherSummary,
  CreateLoginInput,
  ItemSelection,
  LoginSecret,
  MatchSummary,
  TotpCode,
  UpdateLoginInput,
  VaultBackend,
} from "../backend/types";
import { CipherType } from "../crypto/cipher";
import { CryptoError } from "../crypto/symmetric";
import {
  assertPasskey,
  createPasskey,
  preparePasskeyCreate,
  preparePasskeyGet,
} from "../passkey/service";
import type {
  PasskeyAssertRequest,
  PasskeyAssertResponsePayload,
  PasskeyCreateRequest,
  PasskeyCreateResponsePayload,
  PasskeyPrepareCreateRequest,
  PasskeyPrepareCreateResult,
  PasskeyPrepareGetRequest,
  PasskeyPrepareGetResult,
} from "../passkey/types";
import { isUrlBlocked, type UserSettings } from "../session/session";
import {
  isHttpUrl,
  PendingSaveStore,
  type SavePromptMetadata,
} from "./pending-save";

export type { SavePromptMetadata } from "./pending-save";

export type PrivilegedRequest =
  | { type: "vault/status" }
  | { type: "vault/login"; input: LoginInput }
  | { type: "vault/send-email-two-factor"; input: VerificationChallengeInput }
  | { type: "vault/resend-new-device-otp"; input: VerificationChallengeInput }
  | { type: "vault/unlock"; masterPassword?: string }
  | { type: "vault/verify-master-password"; masterPassword: string }
  | { type: "vault/lock" }
  | { type: "vault/logout" }
  | { type: "vault/switch-account"; accountKey: string }
  | { type: "vault/remove-account"; accountKey: string }
  | { type: "vault/sync" }
  | { type: "vault/matches-for-tab"; tabId: number }
  | { type: "vault/search"; query: string }
  | { type: "vault/get-cipher"; id: string }
  | { type: "vault/get-cipher-totp"; id: string }
  | { type: "vault/get-secret"; selection: ItemSelection }
  | { type: "vault/get-totp"; selection: ItemSelection }
  | { type: "vault/create-login"; input: CreateLoginInput }
  | { type: "vault/update-login"; input: UpdateLoginInput }
  | { type: "vault/delete-cipher"; id: string }
  | { type: "vault/fill-tab"; tabId: number; id: string; revision: string; frameId?: number }
  | { type: "vault/fill-card"; tabId: number; id: string; expectedUrl: string; frameId?: number }
  | { type: "vault/fill-identity"; tabId: number; id: string; expectedUrl: string; frameId?: number }
  | { type: "settings/get" }
  | { type: "settings/update"; patch: Partial<UserSettings> }
  | { type: "clipboard/schedule-clear" }
  | { type: "bridge/pair"; label?: string; code?: string }
  | { type: "bridge/unpair" }
  | { type: "bridge/set-mode"; mode: BackendMode };

export type ContentRequest =
  | { type: "content/list-matches" }
  | { type: "content/fill-item"; id: string; revision: string }
  | { type: "content/capture-login"; username: string; password: string }
  | { type: "content/confirm-pending-save"; promptId: string }
  | { type: "content/dismiss-pending-save"; promptId: string }
  | { type: "content/passkey-prepare-create"; payload: PasskeyPrepareCreateRequest }
  | { type: "content/passkey-create"; payload: PasskeyCreateRequest }
  | { type: "content/passkey-prepare-get"; payload: PasskeyPrepareGetRequest }
  | { type: "content/passkey-assert"; payload: PasskeyAssertRequest };

export type RuntimeRequest = PrivilegedRequest | ContentRequest;

export interface ApplyFillMessage {
  type: "content/apply-fill";
  expectedUrl: string;
  username: string;
  password: string;
}

export interface ApplyCardFillMessage {
  type: "content/apply-card-fill";
  expectedUrl: string;
  card: CipherCard;
}

export interface ApplyIdentityFillMessage {
  type: "content/apply-identity-fill";
  expectedUrl: string;
  identity: CipherIdentity;
}

export interface ShowSavePromptMessage {
  type: "content/show-save-prompt";
  prompt: SavePromptMetadata;
}

export interface FillTabResult {
  filled: boolean;
  totp?: TotpCode;
}

export interface StructuredFillTabResult {
  filled: boolean;
  filledCount: number;
}

export interface RequestResultMap {
  "vault/status": BackendStatus;
  "vault/login": StandaloneLoginResult;
  "vault/send-email-two-factor": { sent: true };
  "vault/resend-new-device-otp": { sent: true };
  "vault/unlock": BackendStatus;
  "vault/verify-master-password": { valid: boolean };
  "vault/lock": BackendStatus;
  "vault/logout": BackendStatus;
  "vault/switch-account": BackendStatus;
  "vault/remove-account": BackendStatus;
  "vault/sync": BackendStatus;
  "vault/matches-for-tab": MatchSummary[];
  "vault/search": CipherSummary[];
  "vault/get-cipher": CipherDetail;
  "vault/get-cipher-totp": TotpCode;
  "vault/get-secret": LoginSecret;
  "vault/get-totp": TotpCode;
  "vault/create-login": CipherDetail;
  "vault/update-login": CipherDetail;
  "vault/delete-cipher": { deleted: true };
  "vault/fill-tab": FillTabResult;
  "vault/fill-card": StructuredFillTabResult;
  "vault/fill-identity": StructuredFillTabResult;
  "settings/get": UserSettings;
  "settings/update": UserSettings;
  "clipboard/schedule-clear": { scheduled: boolean };
  "bridge/pair": BackendStatus;
  "bridge/unpair": BackendStatus;
  "bridge/set-mode": BackendStatus;
  "content/list-matches": MatchSummary[];
  "content/fill-item": LoginSecret;
  "content/capture-login": { prompt: SavePromptMetadata | null };
  "content/confirm-pending-save": { saved: true };
  "content/dismiss-pending-save": { dismissed: boolean };
  "content/passkey-prepare-create": PasskeyPrepareCreateResult;
  "content/passkey-create": PasskeyCreateResponsePayload;
  "content/passkey-prepare-get": PasskeyPrepareGetResult;
  "content/passkey-assert": PasskeyAssertResponsePayload;
}

export interface MessageError {
  code: string;
  message: string;
}

export type MessageResponse<T = unknown> =
  | { ok: true; data: T }
  | { ok: false; error: MessageError };

export interface MessageSender {
  id?: string;
  url?: string;
  tab?: { id?: number; url?: string };
  frameId?: number;
}

export interface TabsAdapter {
  get(tabId: number): Promise<{ id?: number; url?: string }>;
  sendMessage(
    tabId: number,
    message:
      | ApplyFillMessage
      | ApplyCardFillMessage
      | ApplyIdentityFillMessage
      | ShowSavePromptMessage,
    options?: { frameId?: number },
  ): Promise<unknown>;
}

export interface MessageRouterDeps {
  runtimeId: string;
  extensionUrlPrefix?: string;
  backend?: StandaloneBackend;
  backendManager?: BackendManager;
  tabs?: TabsAdapter;
  pendingSaves?: PendingSaveStore;
  onStateChange?: () => void | Promise<void>;
  onClipboardCopy?: (text: string) => void | Promise<void>;
  onScheduleClipboardClear?: () => Promise<boolean>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorResponse(code: string, message: string): MessageResponse<never> {
  return { ok: false, error: { code, message } };
}

function okResponse<T>(data: T): MessageResponse<T> {
  return { ok: true, data };
}

function serializeError(err: unknown): MessageResponse<never> {
  if (
    err instanceof BackendError ||
    err instanceof NativeBridgeError ||
    err instanceof ApiError ||
    err instanceof CryptoError
  ) {
    return errorResponse(err.code, err.message);
  }
  if (err instanceof Error) {
    return errorResponse("INTERNAL_ERROR", err.message);
  }
  return errorResponse("INTERNAL_ERROR", "An unexpected error occurred.");
}

function isPrivilegedType(type: string): boolean {
  return (
    type.startsWith("vault/") ||
    type.startsWith("settings/") ||
    type.startsWith("clipboard/") ||
    type.startsWith("bridge/")
  );
}

function isPrivilegedSender(sender: MessageSender, extensionUrlPrefix?: string): boolean {
  if (sender.tab === undefined) {
    return true;
  }
  return (
    extensionUrlPrefix !== undefined &&
    typeof sender.url === "string" &&
    sender.url.startsWith(extensionUrlPrefix)
  );
}

function resolveSenderUrl(sender: MessageSender): string {
  if (typeof sender.url === "string" && sender.url.length > 0) {
    return sender.url;
  }
  if (
    (sender.frameId === undefined || sender.frameId === 0) &&
    typeof sender.tab?.url === "string" &&
    sender.tab.url.length > 0
  ) {
    return sender.tab.url;
  }
  return "";
}

export function createMessageRouter(
  deps: MessageRouterDeps,
): (message: unknown, sender: MessageSender) => Promise<MessageResponse> {
  const {
    runtimeId,
    extensionUrlPrefix,
    backend,
    backendManager,
    tabs,
    onStateChange,
    onClipboardCopy,
    onScheduleClipboardClear,
  } = deps;
  const pendingSaves = deps.pendingSaves ?? new PendingSaveStore();

  const standaloneFallback = backend ?? backendManager?.standalone;
  if (!standaloneFallback) {
    throw new Error("createMessageRouter requires backend or backendManager.");
  }

  const getActive = async (): Promise<VaultBackend> =>
    backendManager ? backendManager.getActiveBackend() : standaloneFallback;

  const getStandalone = async (): Promise<StandaloneBackend> =>
    backendManager ? backendManager.requireStandalone() : standaloneFallback;

  const getSettings = async (): Promise<UserSettings> =>
    backendManager ? backendManager.getSettings() : standaloneFallback.getSettings();

  const updateSettings = async (patch: Partial<UserSettings>): Promise<UserSettings> =>
    backendManager ? backendManager.updateSettings(patch) : standaloneFallback.updateSettings(patch);

  return async (message: unknown, sender: MessageSender): Promise<MessageResponse> => {
    if (!sender || sender.id !== runtimeId) {
      return errorResponse("FORBIDDEN", "Untrusted message sender.");
    }

    if (!isRecord(message) || typeof message.type !== "string") {
      return errorResponse("INVALID_MESSAGE", "Message must include a string type.");
    }

    const type = message.type;

    if (isPrivilegedType(type) && !isPrivilegedSender(sender, extensionUrlPrefix)) {
      return errorResponse("FORBIDDEN", "Content scripts cannot call privileged endpoints.");
    }

    try {
      switch (type) {
        case "vault/status": {
          const active = await getActive();
          return okResponse(await active.getStatus());
        }

        case "vault/login": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/login" }>;
          const standalone = await getStandalone();
          const result = await standalone.login(req.input);
          if (result.status === "authenticated") {
            await onStateChange?.();
          }
          return okResponse(result);
        }

        case "vault/send-email-two-factor": {
          const req = message as Extract<
            PrivilegedRequest,
            { type: "vault/send-email-two-factor" }
          >;
          const standalone = await getStandalone();
          await standalone.sendEmailTwoFactor(req.input);
          return okResponse({ sent: true as const });
        }

        case "vault/resend-new-device-otp": {
          const req = message as Extract<
            PrivilegedRequest,
            { type: "vault/resend-new-device-otp" }
          >;
          const standalone = await getStandalone();
          await standalone.resendNewDeviceOtp(req.input);
          return okResponse({ sent: true as const });
        }

        case "vault/unlock": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/unlock" }>;
          const active = await getActive();
          const status = await active.requestUnlock(
            req.masterPassword !== undefined
              ? { masterPassword: req.masterPassword }
              : undefined,
          );
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/verify-master-password": {
          const req = message as Extract<
            PrivilegedRequest,
            { type: "vault/verify-master-password" }
          >;
          const standalone = await getStandalone();
          const valid = await standalone.verifyMasterPassword(
            typeof req.masterPassword === "string" ? req.masterPassword : "",
          );
          return okResponse({ valid });
        }

        case "vault/lock": {
          const standalone = await getStandalone();
          pendingSaves.clearAll();
          await standalone.lock();
          const status = await standalone.getStatus();
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/logout": {
          const standalone = await getStandalone();
          pendingSaves.clearAll();
          const status = await standalone.logout();
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/switch-account": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/switch-account" }>;
          const standalone = await getStandalone();
          const status = await standalone.switchAccount(
            typeof req.accountKey === "string" ? req.accountKey : "",
          );
          pendingSaves.clearAll();
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/remove-account": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/remove-account" }>;
          const standalone = await getStandalone();
          const accountKey = typeof req.accountKey === "string" ? req.accountKey : "";
          const before = await standalone.getStatus();
          const status = await standalone.logout(accountKey);
          if (!accountKey || before.activeAccountKey === accountKey) {
            pendingSaves.clearAll();
          }
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/sync": {
          const standalone = await getStandalone();
          const status = await standalone.sync();
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/matches-for-tab": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/matches-for-tab" }>;
          if (!tabs) {
            return errorResponse("UNAVAILABLE", "Tabs API is not available.");
          }
          const tab = await tabs.get(req.tabId);
          if (!tab.url) {
            return okResponse([]);
          }
          const active = await getActive();
          return okResponse(await active.listMatches(tab.url));
        }

        case "vault/search": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/search" }>;
          const standalone = await getStandalone();
          return okResponse(
            await standalone.search(typeof req.query === "string" ? req.query : ""),
          );
        }

        case "vault/get-cipher": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/get-cipher" }>;
          const standalone = await getStandalone();
          return okResponse(await standalone.getCipher(req.id));
        }

        case "vault/get-cipher-totp": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/get-cipher-totp" }>;
          const standalone = await getStandalone();
          return okResponse(await standalone.getCipherTotp(req.id));
        }

        case "vault/get-secret": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/get-secret" }>;
          const active = await getActive();
          return okResponse(await active.getLoginSecret(req.selection));
        }

        case "vault/get-totp": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/get-totp" }>;
          const active = await getActive();
          return okResponse(await active.getTotp(req.selection));
        }

        case "vault/create-login": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/create-login" }>;
          const standalone = await getStandalone();
          const created = await standalone.createLogin(req.input);
          await onStateChange?.();
          return okResponse(created);
        }

        case "vault/update-login": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/update-login" }>;
          const standalone = await getStandalone();
          const updated = await standalone.updateLogin(req.input);
          await onStateChange?.();
          return okResponse(updated);
        }

        case "vault/delete-cipher": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/delete-cipher" }>;
          const standalone = await getStandalone();
          await standalone.deleteCipher(req.id);
          await onStateChange?.();
          return okResponse({ deleted: true as const });
        }

        case "vault/fill-tab": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/fill-tab" }>;
          if (!tabs) {
            return errorResponse("UNAVAILABLE", "Tabs API is not available.");
          }
          if (req.frameId !== undefined && req.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can be filled via vault/fill-tab.",
            );
          }
          const tab = await tabs.get(req.tabId);
          if (!tab.url) {
            return errorResponse("INVALID_URL", "Target tab has no URL.");
          }
          const selection: ItemSelection = {
            url: tab.url,
            id: req.id,
            revision: req.revision,
          };
          const active = await getActive();
          const secret = await active.getLoginSecret(selection);
          const fillMessage: ApplyFillMessage = {
            type: "content/apply-fill",
            expectedUrl: tab.url,
            username: secret.username,
            password: secret.password,
          };
          const fillResponse = await tabs.sendMessage(req.tabId, fillMessage, { frameId: 0 });
          const filled =
            isRecord(fillResponse) && typeof fillResponse.filled === "boolean"
              ? fillResponse.filled
              : true;

          let totp: TotpCode | undefined;
          if (filled) {
            const settings = await getSettings();
            if (settings.copyTotpOnAutofill) {
              try {
                totp = await active.getTotp(selection);
              } catch (err) {
                const isNoTotp =
                  (err instanceof BackendError && err.code === "NO_TOTP") ||
                  (err instanceof NativeBridgeError && err.code === "unavailable");
                if (!isNoTotp) {
                  throw err;
                }
              }
            }

            if (totp) {
              await onClipboardCopy?.(totp.code);
            }
          }

          return okResponse<FillTabResult>({ filled, ...(totp ? { totp } : {}) });
        }

        case "vault/fill-card": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/fill-card" }>;
          if (!tabs) {
            return errorResponse("UNAVAILABLE", "Tabs API is not available.");
          }
          if (req.frameId !== undefined && req.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can be filled via vault/fill-card.",
            );
          }
          if (typeof req.expectedUrl !== "string" || !req.expectedUrl) {
            return errorResponse("INVALID_URL", "Expected URL is required.");
          }
          const tab = await tabs.get(req.tabId);
          if (!tab.url) {
            return errorResponse("INVALID_URL", "Target tab has no URL.");
          }
          if (tab.url !== req.expectedUrl) {
            return errorResponse("ORIGIN_MISMATCH", "Target tab URL has changed.");
          }
          const standalone = await getStandalone();
          const cipher = await standalone.getCipher(req.id);
          if (cipher.type !== CipherType.Card || !cipher.card) {
            return errorResponse("INVALID_INPUT", "Selected item is not a card.");
          }
          const fillMessage: ApplyCardFillMessage = {
            type: "content/apply-card-fill",
            expectedUrl: req.expectedUrl,
            card: cipher.card,
          };
          const fillResponse = await tabs.sendMessage(req.tabId, fillMessage, { frameId: 0 });
          const filled =
            isRecord(fillResponse) && typeof fillResponse.filled === "boolean"
              ? fillResponse.filled
              : false;
          const filledCount =
            isRecord(fillResponse) && typeof fillResponse.filledCount === "number"
              ? fillResponse.filledCount
              : filled
                ? 1
                : 0;
          return okResponse<StructuredFillTabResult>({ filled, filledCount });
        }

        case "vault/fill-identity": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/fill-identity" }>;
          if (!tabs) {
            return errorResponse("UNAVAILABLE", "Tabs API is not available.");
          }
          if (req.frameId !== undefined && req.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can be filled via vault/fill-identity.",
            );
          }
          if (typeof req.expectedUrl !== "string" || !req.expectedUrl) {
            return errorResponse("INVALID_URL", "Expected URL is required.");
          }
          const tab = await tabs.get(req.tabId);
          if (!tab.url) {
            return errorResponse("INVALID_URL", "Target tab has no URL.");
          }
          if (tab.url !== req.expectedUrl) {
            return errorResponse("ORIGIN_MISMATCH", "Target tab URL has changed.");
          }
          const standalone = await getStandalone();
          const cipher = await standalone.getCipher(req.id);
          if (cipher.type !== CipherType.Identity || !cipher.identity) {
            return errorResponse("INVALID_INPUT", "Selected item is not an identity.");
          }
          const fillMessage: ApplyIdentityFillMessage = {
            type: "content/apply-identity-fill",
            expectedUrl: req.expectedUrl,
            identity: cipher.identity,
          };
          const fillResponse = await tabs.sendMessage(req.tabId, fillMessage, { frameId: 0 });
          const filled =
            isRecord(fillResponse) && typeof fillResponse.filled === "boolean"
              ? fillResponse.filled
              : false;
          const filledCount =
            isRecord(fillResponse) && typeof fillResponse.filledCount === "number"
              ? fillResponse.filledCount
              : filled
                ? 1
                : 0;
          return okResponse<StructuredFillTabResult>({ filled, filledCount });
        }

        case "settings/get":
          return okResponse(await getSettings());

        case "settings/update": {
          const req = message as Extract<PrivilegedRequest, { type: "settings/update" }>;
          const updated = await updateSettings(req.patch);
          await onStateChange?.();
          return okResponse(updated);
        }

        case "clipboard/schedule-clear": {
          const scheduled = (await onScheduleClipboardClear?.()) ?? false;
          return okResponse({ scheduled });
        }

        case "bridge/pair": {
          if (!backendManager) {
            return errorResponse("UNAVAILABLE", "Native bridge is not configured.");
          }
          const req = message as Extract<PrivilegedRequest, { type: "bridge/pair" }>;
          const status = await backendManager.pairBridge({
            label: typeof req.label === "string" ? req.label : undefined,
            code: typeof req.code === "string" ? req.code : undefined,
          });
          await onStateChange?.();
          return okResponse(status);
        }

        case "bridge/unpair": {
          if (!backendManager) {
            return errorResponse("UNAVAILABLE", "Native bridge is not configured.");
          }
          const status = await backendManager.unpairBridge();
          await onStateChange?.();
          return okResponse(status);
        }

        case "bridge/set-mode": {
          if (!backendManager) {
            return errorResponse("UNAVAILABLE", "Native bridge is not configured.");
          }
          const req = message as Extract<PrivilegedRequest, { type: "bridge/set-mode" }>;
          if (req.mode !== "standalone" && req.mode !== "native-bridge") {
            return errorResponse("INVALID_INPUT", "Invalid backend mode.");
          }
          const status = await backendManager.setMode(req.mode);
          await onStateChange?.();
          return okResponse(status);
        }

        case "content/list-matches": {
          if (sender.frameId !== undefined && sender.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can list inline autofill matches.",
            );
          }
          const settings = await getSettings();
          if (!settings.inlineAutofillEnabled) {
            return errorResponse("INLINE_DISABLED", "Inline autofill is disabled.");
          }
          const url = resolveSenderUrl(sender);
          if (!url) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          if (isUrlBlocked(url, settings.blockedDomains)) {
            return errorResponse("INLINE_DISABLED", "Inline autofill is disabled for this domain.");
          }
          const active = await getActive();
          return okResponse(await active.listMatches(url));
        }

        case "content/fill-item": {
          if (sender.frameId !== undefined && sender.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can fill logins.",
            );
          }
          const url = resolveSenderUrl(sender);
          if (!url) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          const id = typeof message.id === "string" ? message.id : "";
          const revision = typeof message.revision === "string" ? message.revision : "";
          if (!id) {
            return errorResponse("INVALID_INPUT", "Item id is required.");
          }
          const selection: ItemSelection = { url, id, revision };
          const active = await getActive();
          const matches = await active.listMatches(url);
          const matched = matches.find((item) => item.id === id);
          if (matched?.reprompt) {
            return errorResponse(
              "REPROMPT_REQUIRED",
              "Open GoVault to verify your master password before filling this item.",
            );
          }
          const secret = await active.getLoginSecret(selection);

          const settings = await getSettings();
          if (settings.copyTotpOnAutofill) {
            try {
              const totp = await active.getTotp(selection);
              await onClipboardCopy?.(totp.code);
            } catch {
              // Best-effort TOTP copy; never block login fill.
            }
          }

          return okResponse(secret);
        }

        case "content/capture-login": {
          if (sender.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can capture login submissions.",
            );
          }
          const tabId = sender.tab?.id;
          if (typeof tabId !== "number") {
            return errorResponse("FORBIDDEN", "Sender tab is unavailable.");
          }
          const senderUrl = typeof sender.url === "string" ? sender.url : "";
          if (!isHttpUrl(senderUrl)) {
            return errorResponse("INVALID_URL", "Sender URL must use http or https.");
          }

          const username = typeof message.username === "string" ? message.username : "";
          const password = typeof message.password === "string" ? message.password : "";
          if (password.length === 0) {
            return okResponse({ prompt: null });
          }

          const settings = await getSettings();
          const active = await getActive();
          if (
            !settings.savePromptEnabled ||
            !active.capabilities.canEditVault ||
            isUrlBlocked(senderUrl, settings.blockedDomains)
          ) {
            return okResponse({ prompt: null });
          }

          const standalone = await getStandalone();
          const decision = await standalone.evaluateCapturedLogin(senderUrl, username, password);
          if (decision.action === "none") {
            return okResponse({ prompt: null });
          }

          const prompt = pendingSaves.set(tabId, {
            mode: decision.action,
            url: senderUrl,
            host: decision.host,
            username: decision.username,
            itemName: decision.itemName,
            password: decision.password,
            ...(decision.action === "update" ? { cipherId: decision.cipherId } : {}),
          });

          return okResponse({ prompt });
        }

        case "content/confirm-pending-save": {
          if (sender.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can confirm a pending save.",
            );
          }
          const tabId = sender.tab?.id;
          if (typeof tabId !== "number") {
            return errorResponse("FORBIDDEN", "Sender tab is unavailable.");
          }
          const senderUrl = typeof sender.url === "string" ? sender.url : "";
          if (!isHttpUrl(senderUrl)) {
            return errorResponse("INVALID_URL", "Sender URL must use http or https.");
          }
          const promptId = typeof message.promptId === "string" ? message.promptId : "";
          if (!promptId) {
            return errorResponse("INVALID_INPUT", "Prompt id is required.");
          }

          const entry = pendingSaves.beginConfirm(tabId, promptId, senderUrl);
          if (!entry) {
            return errorResponse("NOT_FOUND", "No matching pending save prompt.");
          }

          try {
            const standalone = await getStandalone();
            if (entry.prompt.mode === "update") {
              const target = await standalone.getCipher(entry.cipherId!);
              if (target.reprompt) {
                throw new BackendError(
                  "REPROMPT_REQUIRED",
                  "Master password reprompt is required to update this item.",
                );
              }
              await standalone.updateLogin({
                id: entry.cipherId!,
                name: entry.prompt.itemName,
                password: entry.password,
              });
            } else {
              await standalone.createLogin({
                name: entry.prompt.itemName,
                username: entry.prompt.username || undefined,
                password: entry.password,
                uris: [{ uri: entry.uri }],
              });
            }
            pendingSaves.completeConfirm(tabId, promptId);
          } catch (err) {
            if (
              (err instanceof BackendError &&
                (err.code === "LOCKED" || err.code === "SIGNED_OUT")) ||
              (err instanceof ApiError && err.code === "AUTH_EXPIRED")
            ) {
              pendingSaves.clearAll();
            } else {
              pendingSaves.releaseConfirm(tabId, promptId);
            }
            throw err;
          }

          await onStateChange?.();
          return okResponse({ saved: true as const });
        }

        case "content/dismiss-pending-save": {
          if (sender.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can dismiss a pending save.",
            );
          }
          const tabId = sender.tab?.id;
          if (typeof tabId !== "number") {
            return errorResponse("FORBIDDEN", "Sender tab is unavailable.");
          }
          const senderUrl = typeof sender.url === "string" ? sender.url : "";
          if (!isHttpUrl(senderUrl)) {
            return errorResponse("INVALID_URL", "Sender URL must use http or https.");
          }
          const promptId = typeof message.promptId === "string" ? message.promptId : "";
          if (!promptId) {
            return okResponse({ dismissed: false });
          }
          return okResponse({ dismissed: pendingSaves.dismiss(tabId, promptId, senderUrl) });
        }

        case "content/passkey-prepare-create": {
          if (sender.frameId !== 0) {
            return errorResponse("FORBIDDEN", "Passkeys are only allowed in top-level frames.");
          }
          const senderUrl = typeof sender.url === "string" ? sender.url : "";
          if (!senderUrl) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          const payload = isRecord(message.payload)
            ? (message.payload as unknown as PasskeyPrepareCreateRequest)
            : null;
          if (!payload) {
            return errorResponse("INVALID_INPUT", "Missing passkey payload.");
          }
          const [settings, active] = await Promise.all([getSettings(), getActive()]);
          return okResponse(
            await preparePasskeyCreate(
              {
                senderUrl,
                senderFrameId: sender.frameId,
                settings,
                isStandaloneActive: active.mode === "standalone",
                standalone: standaloneFallback,
              },
              payload,
            ),
          );
        }

        case "content/passkey-create": {
          if (sender.frameId !== 0) {
            return errorResponse("FORBIDDEN", "Passkeys are only allowed in top-level frames.");
          }
          const senderUrl = typeof sender.url === "string" ? sender.url : "";
          if (!senderUrl) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          const payload = isRecord(message.payload)
            ? (message.payload as unknown as PasskeyCreateRequest)
            : null;
          if (!payload) {
            return errorResponse("INVALID_INPUT", "Missing passkey payload.");
          }
          const [settings, active] = await Promise.all([getSettings(), getActive()]);
          const created = await createPasskey(
            {
              senderUrl,
              senderFrameId: sender.frameId,
              settings,
              isStandaloneActive: active.mode === "standalone",
              standalone: standaloneFallback,
            },
            payload,
          );
          await onStateChange?.();
          return okResponse(created);
        }

        case "content/passkey-prepare-get": {
          if (sender.frameId !== 0) {
            return errorResponse("FORBIDDEN", "Passkeys are only allowed in top-level frames.");
          }
          const senderUrl = typeof sender.url === "string" ? sender.url : "";
          if (!senderUrl) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          const payload = isRecord(message.payload)
            ? (message.payload as unknown as PasskeyPrepareGetRequest)
            : null;
          if (!payload) {
            return errorResponse("INVALID_INPUT", "Missing passkey payload.");
          }
          const [settings, active] = await Promise.all([getSettings(), getActive()]);
          return okResponse(
            await preparePasskeyGet(
              {
                senderUrl,
                senderFrameId: sender.frameId,
                settings,
                isStandaloneActive: active.mode === "standalone",
                standalone: standaloneFallback,
              },
              payload,
            ),
          );
        }

        case "content/passkey-assert": {
          if (sender.frameId !== 0) {
            return errorResponse("FORBIDDEN", "Passkeys are only allowed in top-level frames.");
          }
          const senderUrl = typeof sender.url === "string" ? sender.url : "";
          if (!senderUrl) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          const payload = isRecord(message.payload)
            ? (message.payload as unknown as PasskeyAssertRequest)
            : null;
          if (!payload) {
            return errorResponse("INVALID_INPUT", "Missing passkey payload.");
          }
          const [settings, active] = await Promise.all([getSettings(), getActive()]);
          return okResponse(
            await assertPasskey(
              {
                senderUrl,
                senderFrameId: sender.frameId,
                settings,
                isStandaloneActive: active.mode === "standalone",
                standalone: standaloneFallback,
              },
              payload,
            ),
          );
        }

        default:
          return errorResponse("UNKNOWN_MESSAGE", `Unknown message type: ${type}`);
      }
    } catch (err) {
      return serializeError(err);
    }
  };
}
