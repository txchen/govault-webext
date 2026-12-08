import { ApiError } from "../api/client";
import {
  BackendError,
  type LoginInput,
  type StandaloneBackend,
  type StandaloneLoginResult,
  type VerificationChallengeInput,
} from "../backend/standalone";
import type {
  BackendStatus,
  CipherDetail,
  CipherSummary,
  CreateLoginInput,
  ItemSelection,
  LoginSecret,
  MatchSummary,
  TotpCode,
  UpdateLoginInput,
} from "../backend/types";
import { CryptoError } from "../crypto/symmetric";
import type { UserSettings } from "../session/session";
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
  | { type: "vault/lock" }
  | { type: "vault/logout" }
  | { type: "vault/switch-account"; accountKey: string }
  | { type: "vault/remove-account"; accountKey: string }
  | { type: "vault/sync" }
  | { type: "vault/matches-for-tab"; tabId: number }
  | { type: "vault/search"; query: string }
  | { type: "vault/get-cipher"; id: string }
  | { type: "vault/get-cipher-totp"; id: string }
  | { type: "vault/get-totp"; selection: ItemSelection }
  | { type: "vault/create-login"; input: CreateLoginInput }
  | { type: "vault/update-login"; input: UpdateLoginInput }
  | { type: "vault/delete-cipher"; id: string }
  | { type: "vault/fill-tab"; tabId: number; id: string; revision: string; frameId?: number }
  | { type: "settings/get" }
  | { type: "settings/update"; patch: Partial<UserSettings> }
  | { type: "clipboard/schedule-clear" };

export type ContentRequest =
  | { type: "content/list-matches" }
  | { type: "content/fill-item"; id: string; revision: string }
  | { type: "content/capture-login"; username: string; password: string }
  | { type: "content/confirm-pending-save"; promptId: string }
  | { type: "content/dismiss-pending-save"; promptId: string };

export type RuntimeRequest = PrivilegedRequest | ContentRequest;

export interface ApplyFillMessage {
  type: "content/apply-fill";
  username: string;
  password: string;
}

export interface ShowSavePromptMessage {
  type: "content/show-save-prompt";
  prompt: SavePromptMetadata;
}

export interface FillTabResult {
  filled: boolean;
  totp?: TotpCode;
}

export interface RequestResultMap {
  "vault/status": BackendStatus;
  "vault/login": StandaloneLoginResult;
  "vault/send-email-two-factor": { sent: true };
  "vault/resend-new-device-otp": { sent: true };
  "vault/unlock": BackendStatus;
  "vault/lock": BackendStatus;
  "vault/logout": BackendStatus;
  "vault/switch-account": BackendStatus;
  "vault/remove-account": BackendStatus;
  "vault/sync": BackendStatus;
  "vault/matches-for-tab": MatchSummary[];
  "vault/search": CipherSummary[];
  "vault/get-cipher": CipherDetail;
  "vault/get-cipher-totp": TotpCode;
  "vault/get-totp": TotpCode;
  "vault/create-login": CipherDetail;
  "vault/update-login": CipherDetail;
  "vault/delete-cipher": { deleted: true };
  "vault/fill-tab": FillTabResult;
  "settings/get": UserSettings;
  "settings/update": UserSettings;
  "clipboard/schedule-clear": { scheduled: boolean };
  "content/list-matches": MatchSummary[];
  "content/fill-item": LoginSecret;
  "content/capture-login": { prompt: SavePromptMetadata | null };
  "content/confirm-pending-save": { saved: true };
  "content/dismiss-pending-save": { dismissed: boolean };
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
    message: ApplyFillMessage | ShowSavePromptMessage,
    options?: { frameId?: number },
  ): Promise<unknown>;
}

export interface MessageRouterDeps {
  runtimeId: string;
  extensionUrlPrefix?: string;
  backend: StandaloneBackend;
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
  if (err instanceof BackendError || err instanceof ApiError || err instanceof CryptoError) {
    return errorResponse(err.code, err.message);
  }
  if (err instanceof Error) {
    return errorResponse("INTERNAL_ERROR", err.message);
  }
  return errorResponse("INTERNAL_ERROR", "An unexpected error occurred.");
}

function isPrivilegedType(type: string): boolean {
  return type.startsWith("vault/") || type.startsWith("settings/") || type.startsWith("clipboard/");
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
    tabs,
    onStateChange,
    onClipboardCopy,
    onScheduleClipboardClear,
  } = deps;
  const pendingSaves = deps.pendingSaves ?? new PendingSaveStore();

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
        case "vault/status":
          return okResponse(await backend.getStatus());

        case "vault/login": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/login" }>;
          const result = await backend.login(req.input);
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
          await backend.sendEmailTwoFactor(req.input);
          return okResponse({ sent: true as const });
        }

        case "vault/resend-new-device-otp": {
          const req = message as Extract<
            PrivilegedRequest,
            { type: "vault/resend-new-device-otp" }
          >;
          await backend.resendNewDeviceOtp(req.input);
          return okResponse({ sent: true as const });
        }

        case "vault/unlock": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/unlock" }>;
          const status = await backend.requestUnlock(
            req.masterPassword !== undefined
              ? { masterPassword: req.masterPassword }
              : undefined,
          );
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/lock": {
          pendingSaves.clearAll();
          await backend.lock();
          const status = await backend.getStatus();
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/logout": {
          pendingSaves.clearAll();
          const status = await backend.logout();
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/switch-account": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/switch-account" }>;
          const status = await backend.switchAccount(
            typeof req.accountKey === "string" ? req.accountKey : "",
          );
          pendingSaves.clearAll();
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/remove-account": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/remove-account" }>;
          const accountKey = typeof req.accountKey === "string" ? req.accountKey : "";
          const before = await backend.getStatus();
          const status = await backend.logout(accountKey);
          if (!accountKey || before.activeAccountKey === accountKey) {
            pendingSaves.clearAll();
          }
          await onStateChange?.();
          return okResponse(status);
        }

        case "vault/sync": {
          const status = await backend.sync();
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
          return okResponse(await backend.listMatches(tab.url));
        }

        case "vault/search": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/search" }>;
          return okResponse(await backend.search(typeof req.query === "string" ? req.query : ""));
        }

        case "vault/get-cipher": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/get-cipher" }>;
          return okResponse(await backend.getCipher(req.id));
        }

        case "vault/get-cipher-totp": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/get-cipher-totp" }>;
          return okResponse(await backend.getCipherTotp(req.id));
        }

        case "vault/get-totp": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/get-totp" }>;
          return okResponse(await backend.getTotp(req.selection));
        }

        case "vault/create-login": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/create-login" }>;
          const created = await backend.createLogin(req.input);
          await onStateChange?.();
          return okResponse(created);
        }

        case "vault/update-login": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/update-login" }>;
          const updated = await backend.updateLogin(req.input);
          await onStateChange?.();
          return okResponse(updated);
        }

        case "vault/delete-cipher": {
          const req = message as Extract<PrivilegedRequest, { type: "vault/delete-cipher" }>;
          await backend.deleteCipher(req.id);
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
          const secret = await backend.getLoginSecret(selection);
          const fillMessage: ApplyFillMessage = {
            type: "content/apply-fill",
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
            const settings = await backend.getSettings();
            if (settings.copyTotpOnAutofill) {
              try {
                totp = await backend.getTotp(selection);
              } catch (err) {
                if (!(err instanceof BackendError) || err.code !== "NO_TOTP") {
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

        case "settings/get":
          return okResponse(await backend.getSettings());

        case "settings/update": {
          const req = message as Extract<PrivilegedRequest, { type: "settings/update" }>;
          const updated = await backend.updateSettings(req.patch);
          await onStateChange?.();
          return okResponse(updated);
        }

        case "clipboard/schedule-clear": {
          const scheduled = (await onScheduleClipboardClear?.()) ?? false;
          return okResponse({ scheduled });
        }

        case "content/list-matches": {
          if (sender.frameId !== undefined && sender.frameId !== 0) {
            return errorResponse(
              "FORBIDDEN",
              "Only top-level frames can list inline autofill matches.",
            );
          }
          const settings = await backend.getSettings();
          if (!settings.inlineAutofillEnabled) {
            return errorResponse("INLINE_DISABLED", "Inline autofill is disabled.");
          }
          const url = resolveSenderUrl(sender);
          if (!url) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          return okResponse(await backend.listMatches(url));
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
          const secret = await backend.getLoginSecret(selection);

          const settings = await backend.getSettings();
          if (settings.copyTotpOnAutofill) {
            try {
              const totp = await backend.getTotp(selection);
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

          const settings = await backend.getSettings();
          if (!settings.savePromptEnabled || !backend.capabilities.canEditVault) {
            return okResponse({ prompt: null });
          }

          const decision = await backend.evaluateCapturedLogin(senderUrl, username, password);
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
            if (entry.prompt.mode === "update") {
              await backend.updateLogin({
                id: entry.cipherId!,
                name: entry.prompt.itemName,
                password: entry.password,
              });
            } else {
              await backend.createLogin({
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

        default:
          return errorResponse("UNKNOWN_MESSAGE", `Unknown message type: ${type}`);
      }
    } catch (err) {
      return serializeError(err);
    }
  };
}
