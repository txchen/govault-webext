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
  ItemSelection,
  LoginSecret,
  MatchSummary,
  TotpCode,
} from "../backend/types";
import { CryptoError } from "../crypto/symmetric";
import type { UserSettings } from "../session/session";

export type PrivilegedRequest =
  | { type: "vault/status" }
  | { type: "vault/login"; input: LoginInput }
  | { type: "vault/send-email-two-factor"; input: VerificationChallengeInput }
  | { type: "vault/resend-new-device-otp"; input: VerificationChallengeInput }
  | { type: "vault/unlock"; masterPassword?: string }
  | { type: "vault/lock" }
  | { type: "vault/logout" }
  | { type: "vault/sync" }
  | { type: "vault/matches-for-tab"; tabId: number }
  | { type: "vault/search"; query: string }
  | { type: "vault/get-cipher"; id: string }
  | { type: "vault/get-cipher-totp"; id: string }
  | { type: "vault/get-totp"; selection: ItemSelection }
  | { type: "vault/fill-tab"; tabId: number; id: string; revision: string; frameId?: number }
  | { type: "settings/get" }
  | { type: "settings/update"; patch: Partial<UserSettings> };

export type ContentRequest =
  | { type: "content/list-matches" }
  | { type: "content/fill-item"; id: string; revision: string };

export type RuntimeRequest = PrivilegedRequest | ContentRequest;

export interface ApplyFillMessage {
  type: "content/apply-fill";
  username: string;
  password: string;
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
  "vault/sync": BackendStatus;
  "vault/matches-for-tab": MatchSummary[];
  "vault/search": CipherSummary[];
  "vault/get-cipher": CipherDetail;
  "vault/get-cipher-totp": TotpCode;
  "vault/get-totp": TotpCode;
  "vault/fill-tab": FillTabResult;
  "settings/get": UserSettings;
  "settings/update": UserSettings;
  "content/list-matches": MatchSummary[];
  "content/fill-item": LoginSecret;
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
    message: ApplyFillMessage,
    options?: { frameId?: number },
  ): Promise<unknown>;
}

export interface MessageRouterDeps {
  runtimeId: string;
  extensionUrlPrefix?: string;
  backend: StandaloneBackend;
  tabs?: TabsAdapter;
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
  return type.startsWith("vault/") || type.startsWith("settings/");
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
  const { runtimeId, extensionUrlPrefix, backend, tabs } = deps;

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
          return okResponse(await backend.login(req.input));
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
          return okResponse(
            await backend.requestUnlock(
              req.masterPassword !== undefined
                ? { masterPassword: req.masterPassword }
                : undefined,
            ),
          );
        }

        case "vault/lock":
          await backend.lock();
          return okResponse(await backend.getStatus());

        case "vault/logout":
          await backend.logout();
          return okResponse(await backend.getStatus());

        case "vault/sync":
          return okResponse(await backend.sync());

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
          await tabs.sendMessage(req.tabId, fillMessage, { frameId: 0 });

          const settings = await backend.getSettings();
          let totp: TotpCode | undefined;
          if (settings.copyTotpOnAutofill) {
            try {
              totp = await backend.getTotp(selection);
            } catch (err) {
              if (!(err instanceof BackendError) || err.code !== "NO_TOTP") {
                throw err;
              }
            }
          }

          return okResponse<FillTabResult>({ filled: true, ...(totp ? { totp } : {}) });
        }

        case "settings/get":
          return okResponse(await backend.getSettings());

        case "settings/update": {
          const req = message as Extract<PrivilegedRequest, { type: "settings/update" }>;
          return okResponse(await backend.updateSettings(req.patch));
        }

        case "content/list-matches": {
          const url = resolveSenderUrl(sender);
          if (!url) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          return okResponse(await backend.listMatches(url));
        }

        case "content/fill-item": {
          const url = resolveSenderUrl(sender);
          if (!url) {
            return errorResponse("INVALID_URL", "Sender URL is unavailable.");
          }
          const id = typeof message.id === "string" ? message.id : "";
          const revision = typeof message.revision === "string" ? message.revision : "";
          if (!id) {
            return errorResponse("INVALID_INPUT", "Item id is required.");
          }
          return okResponse(await backend.getLoginSecret({ url, id, revision }));
        }

        default:
          return errorResponse("UNKNOWN_MESSAGE", `Unknown message type: ${type}`);
      }
    } catch (err) {
      return serializeError(err);
    }
  };
}
