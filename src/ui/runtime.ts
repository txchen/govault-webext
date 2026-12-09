import type { BackendStatus } from "../core/backend/types";
import type {
  MessageResponse,
  PrivilegedRequest,
  RequestResultMap,
} from "../core/messaging/protocol";

export interface ActiveTabInfo {
  id: number;
  url: string;
}

interface ExtensionRuntimeLike {
  runtime?: {
    sendMessage(message: unknown): Promise<unknown>;
    connectNative?: (application: string) => unknown;
    reload?: () => void;
    openOptionsPage?: () => Promise<void> | void;
    onMessage?: {
      addListener(listener: (message: unknown) => void): void;
      removeListener(listener: (message: unknown) => void): void;
    };
  };
  tabs?: {
    query(queryInfo: { active: boolean; currentWindow: boolean }): Promise<
      Array<{ id?: number; url?: string }>
    >;
  };
  permissions?: {
    request(permissions: { permissions: string[] }): Promise<boolean>;
    contains?(permissions: { permissions: string[] }): Promise<boolean>;
  };
}

function getExtensionApi(): ExtensionRuntimeLike {
  const globalObj = globalThis as {
    browser?: ExtensionRuntimeLike;
    chrome?: ExtensionRuntimeLike;
  };
  return globalObj.browser ?? globalObj.chrome ?? {};
}

export class RuntimeClientError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "RuntimeClientError";
    this.code = code;
  }
}

export async function sendRequest<T extends PrivilegedRequest>(
  request: T,
): Promise<RequestResultMap[T["type"]]> {
  const runtime = getExtensionApi().runtime;
  if (!runtime) {
    throw new RuntimeClientError("UNAVAILABLE", "Extension runtime is unavailable.");
  }

  const response = (await runtime.sendMessage(request)) as MessageResponse<
    RequestResultMap[T["type"]]
  >;

  if (!response || typeof response !== "object") {
    throw new RuntimeClientError("INVALID_RESPONSE", "No response from background service.");
  }

  if (!response.ok) {
    throw new RuntimeClientError(
      response.error?.code ?? "INTERNAL_ERROR",
      response.error?.message ?? "Request failed.",
    );
  }

  return response.data;
}

export async function getActiveTab(): Promise<ActiveTabInfo | null> {
  const tabs = getExtensionApi().tabs;
  if (!tabs) {
    return null;
  }
  const list = await tabs.query({ active: true, currentWindow: true });
  const tab = list[0];
  if (tab?.id === undefined || !tab.url) {
    return null;
  }
  return { id: tab.id, url: tab.url };
}

export async function hasNativeMessagingPermission(): Promise<boolean> {
  const permissions = getExtensionApi().permissions;
  if (!permissions?.contains) {
    return false;
  }
  try {
    return await permissions.contains({ permissions: ["nativeMessaging"] });
  } catch {
    return false;
  }
}

export async function requestNativeMessagingPermission(): Promise<boolean> {
  const permissions = getExtensionApi().permissions;
  if (!permissions?.request) {
    return false;
  }
  try {
    return await permissions.request({ permissions: ["nativeMessaging"] });
  } catch {
    return false;
  }
}

export function needsNativeMessagingReload(): boolean {
  const runtime = getExtensionApi().runtime;
  return Boolean(runtime && typeof runtime.connectNative !== "function");
}

export function reloadExtension(): void {
  getExtensionApi().runtime?.reload?.();
}

export function openOptionsPage(): void {
  const runtime = getExtensionApi().runtime;
  void runtime?.openOptionsPage?.();
}

export async function copyToClipboard(text: string, scheduleClear = true): Promise<void> {
  await navigator.clipboard.writeText(text);
  if (scheduleClear) {
    try {
      await sendRequest({ type: "clipboard/schedule-clear" });
    } catch {
      // Clipboard write already succeeded; alarm scheduling is best-effort.
    }
  }
}

export function subscribeStatusChanged(
  onStatus: (status: BackendStatus) => void,
): () => void {
  const onMessage = getExtensionApi().runtime?.onMessage;
  if (!onMessage) {
    return () => {};
  }
  const listener = (message: unknown) => {
    if (
      typeof message === "object" &&
      message !== null &&
      (message as Record<string, unknown>).type === "vault/status-changed" &&
      typeof (message as Record<string, unknown>).status === "object" &&
      (message as Record<string, unknown>).status !== null
    ) {
      onStatus((message as { status: BackendStatus }).status);
    }
  };
  onMessage.addListener(listener);
  return () => {
    onMessage.removeListener(listener);
  };
}

export function formatServerHost(serverUrl?: string): string {
  if (!serverUrl) {
    return "";
  }
  try {
    return new URL(serverUrl).host;
  } catch {
    return serverUrl;
  }
}
