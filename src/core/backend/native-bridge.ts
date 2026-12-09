import {
  base64Decode,
  base64Encode,
  constantTimeEqual,
  utf8Encode,
  zeroBytes,
} from "../crypto/bytes";
import type { KeyValueStorage } from "../storage/snapshot";
import type {
  BackendCapabilities,
  BackendStatus,
  ItemSelection,
  LoginSecret,
  MatchSummary,
  TotpCode,
  UnlockMethod,
  VaultBackend,
  VaultState,
} from "./types";

export const NATIVE_HOST_PROD = "dev.txchen.govault";
export const NATIVE_HOST_DEV = "dev.txchen.govault.dev";
export const NATIVE_BRIDGE_GRANT_KEY = "govault.nativeBridgeGrant.v1";

const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const PAIRING_CODE_RE = /^[0-9]{6}$/;
const CONTROL_OR_FORMAT_RE = /[\p{Cc}\p{Cf}]/gu;

const DESKTOP_ERROR_CODES = new Set<NativeBridgeErrorCode>([
  "bad_request",
  "unsupported_version",
  "unknown_op",
  "unauthorized",
  "unavailable",
  "pairing_closed",
  "busy",
  "denied",
  "timeout",
  "internal",
]);

const VALID_UNLOCK_METHODS = new Set<UnlockMethod>([
  "master_password",
  "app_password",
  "touch_id",
  "windows_hello",
]);

const VALID_DESKTOP_STATES = new Set<VaultState>([
  "locked",
  "unlocked",
  "signed_out",
  "account_changed",
]);

export const NATIVE_BRIDGE_CAPABILITIES: Readonly<BackendCapabilities> = Object.freeze({
  canSearchAll: false,
  canViewCipherDetail: false,
  canEditVault: false,
  canSync: false,
  canLockLocally: false,
  canManageAuthLocally: false,
});

export type NativeBridgeErrorCode =
  | "bad_request"
  | "unsupported_version"
  | "unknown_op"
  | "unauthorized"
  | "unavailable"
  | "pairing_closed"
  | "busy"
  | "denied"
  | "timeout"
  | "internal"
  | "DISCONNECTED"
  | "NOT_PAIRED"
  | "AUTH_FAILED"
  | "INVALID_RESPONSE";

const ERROR_MESSAGES: Record<NativeBridgeErrorCode, string> = {
  bad_request: "Invalid request sent to GoVault Desktop.",
  unsupported_version: "GoVault Desktop bridge protocol version is not supported.",
  unknown_op: "GoVault Desktop does not support this operation.",
  unauthorized: "Browser pairing is no longer valid. Pair with GoVault Desktop again.",
  unavailable: "Item or vault session is unavailable in GoVault Desktop.",
  pairing_closed: "Open Pair browser in GoVault Desktop Settings before pairing.",
  busy: "Another pairing request is already in progress in GoVault Desktop.",
  denied: "Pairing request was denied in GoVault Desktop.",
  timeout: "Pairing request timed out in GoVault Desktop.",
  internal: "GoVault Desktop encountered an internal error.",
  DISCONNECTED: "Could not connect to GoVault Desktop.",
  NOT_PAIRED: "Browser is not paired with GoVault Desktop.",
  AUTH_FAILED: "GoVault Desktop failed mutual authentication.",
  INVALID_RESPONSE: "Received an invalid response from GoVault Desktop.",
};

export class NativeBridgeError extends Error {
  readonly code: NativeBridgeErrorCode;

  constructor(code: NativeBridgeErrorCode, message?: string) {
    super(message ?? ERROR_MESSAGES[code] ?? "GoVault Desktop request failed.");
    this.name = "NativeBridgeError";
    this.code = code;
  }
}

export interface NativePort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: {
    addListener(listener: (message: unknown) => void): void;
    removeListener(listener: (message: unknown) => void): void;
  };
  onDisconnect: {
    addListener(listener: () => void): void;
    removeListener(listener: () => void): void;
  };
}

export type NativePortConnector = (hostName: string) => NativePort;

export interface NativeBridgeGrant {
  clientId: string;
  token: string;
  label: string;
  pairedAt: string;
}

export interface PairOptions {
  label?: string;
  code?: string;
}

export interface NativeBridgeBackendOptions {
  connectNative: NativePortConnector;
  localStorage: KeyValueStorage;
  hostName?: string;
  defaultLabel?: string;
  idleTimeoutMs?: number;
  randomBytes?: (length: number) => Uint8Array<ArrayBuffer>;
}

interface PendingRequest {
  id: string;
  resolve: (result: Record<string, unknown>) => void;
  reject: (error: Error) => void;
}

export function getNativeHostName(isDev: boolean): string {
  return isDev ? NATIVE_HOST_DEV : NATIVE_HOST_PROD;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(value: string): Uint8Array<ArrayBuffer> {
  if (!value || !BASE64URL_RE.test(value) || value.length % 4 === 1) {
    throw new NativeBridgeError("INVALID_RESPONSE", "Invalid base64url value.");
  }
  const padLength = (4 - (value.length % 4)) % 4;
  const standard = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLength);
  const decoded = base64Decode(standard);
  if (base64UrlEncode(decoded) !== value) {
    throw new NativeBridgeError("INVALID_RESPONSE", "Non-canonical base64url value.");
  }
  return decoded;
}

function defaultRandomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(bytes);
  return bytes;
}

export function generatePairingCode(
  randomBytes: (length: number) => Uint8Array = defaultRandomBytes,
): string {
  const limit = 4_294_000_000;
  for (;;) {
    const raw = randomBytes(4);
    const value =
      ((raw[0]! << 24) | (raw[1]! << 16) | (raw[2]! << 8) | raw[3]!) >>> 0;
    if (value < limit) {
      return String(value % 1_000_000).padStart(6, "0");
    }
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isKnownDesktopErrorCode(code: string): code is NativeBridgeErrorCode {
  return DESKTOP_ERROR_CODES.has(code as NativeBridgeErrorCode);
}

function isSupportedMatchUrl(url: string): boolean {
  if (!url || url.includes("\\")) {
    return false;
  }
  try {
    const parsed = new URL(url);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.hostname.length > 0 &&
      parsed.username === "" &&
      parsed.password === ""
    );
  } catch {
    return false;
  }
}

function sanitizeLabel(label: string): string {
  const cleaned = label.replace(CONTROL_OR_FORMAT_RE, "").trim().slice(0, 80);
  return cleaned || "GoVault Browser";
}

async function deriveHmacKey(tokenBase64Url: string): Promise<CryptoKey> {
  const tokenBytes = base64UrlDecode(tokenBase64Url);
  if (tokenBytes.byteLength !== 32) {
    zeroBytes(tokenBytes);
    throw new NativeBridgeError("AUTH_FAILED", "Invalid pairing token length.");
  }
  let digestBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    const digest = await crypto.subtle.digest("SHA-256", tokenBytes);
    digestBytes = new Uint8Array(digest);
    return await crypto.subtle.importKey(
      "raw",
      digestBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
  } finally {
    zeroBytes(tokenBytes);
    if (digestBytes) {
      zeroBytes(digestBytes);
    }
  }
}

async function computeAuthProof(
  hmacKey: CryptoKey,
  role: "server" | "client",
  clientId: string,
  clientNonce: string,
  serverNonce: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const transcript = utf8Encode(
    `govault-bridge-v1-${role}|${clientId}|${clientNonce}|${serverNonce}`,
  );
  const sig = await crypto.subtle.sign("HMAC", hmacKey, transcript);
  return new Uint8Array(sig);
}

export class NativeBridgeBackend implements VaultBackend {
  readonly mode = "native-bridge" as const;
  readonly capabilities: BackendCapabilities = { ...NATIVE_BRIDGE_CAPABILITIES };

  private readonly connectNative: NativePortConnector;
  private readonly localStorage: KeyValueStorage;
  private readonly hostName: string;
  private readonly defaultLabel: string;
  private readonly idleTimeoutMs: number;
  private readonly randomBytes: (length: number) => Uint8Array<ArrayBuffer>;

  private port: NativePort | null = null;
  private authenticated = false;
  private pending: PendingRequest | null = null;
  private requestCounter = 0;
  private requestQueue: Promise<void> = Promise.resolve();
  private idleTimer: ReturnType<typeof setTimeout> | null = null;

  private readonly onPortMessage = (message: unknown) => {
    this.handleMessage(message);
  };

  private readonly onPortDisconnect = () => {
    this.teardownPort(new NativeBridgeError("DISCONNECTED"));
  };

  constructor(options: NativeBridgeBackendOptions) {
    this.connectNative = options.connectNative;
    this.localStorage = options.localStorage;
    this.hostName = options.hostName ?? NATIVE_HOST_PROD;
    this.defaultLabel = sanitizeLabel(options.defaultLabel ?? "GoVault Browser");
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    this.randomBytes = options.randomBytes ?? defaultRandomBytes;
  }

  disconnect(): void {
    this.teardownPort(new NativeBridgeError("DISCONNECTED", "Native bridge disconnected."));
  }

  async getStatus(): Promise<BackendStatus> {
    const grant = await this.loadGrant();
    if (!grant) {
      return this.makeStatus("signed_out");
    }

    try {
      const result = await this.runAuthorized("status", {});
      return this.parseStatusResult(result);
    } catch (err) {
      if (
        err instanceof NativeBridgeError &&
        (err.code === "unauthorized" || err.code === "NOT_PAIRED")
      ) {
        return this.makeStatus("signed_out");
      }
      return this.makeStatus("disconnected");
    }
  }

  async requestUnlock(): Promise<BackendStatus> {
    await this.runAuthorized("unlock", {});
    return this.getStatus();
  }

  async listMatches(url: string): Promise<MatchSummary[]> {
    if (!isSupportedMatchUrl(url)) {
      return [];
    }
    const result = await this.runAuthorized("list_matches", { url });
    const rawMatches = result.matches;
    if (!Array.isArray(rawMatches)) {
      return [];
    }
    const matches: MatchSummary[] = [];
    for (const item of rawMatches) {
      if (!isRecord(item)) {
        continue;
      }
      if (
        typeof item.id !== "string" ||
        typeof item.revision !== "string" ||
        typeof item.name !== "string"
      ) {
        continue;
      }
      matches.push({
        id: item.id,
        revision: item.revision,
        name: item.name,
        username: typeof item.username === "string" ? item.username : "",
        hasTotp: Boolean(item.hasTotp),
        reprompt: Boolean(item.reprompt),
      });
    }
    return matches;
  }

  async getLoginSecret(selection: ItemSelection): Promise<LoginSecret> {
    const result = await this.runAuthorized("get_secret", {
      url: selection.url,
      id: selection.id,
      revision: selection.revision,
    });
    if (typeof result.username !== "string" || typeof result.password !== "string") {
      throw new NativeBridgeError("INVALID_RESPONSE", "Missing login secret fields.");
    }
    return {
      username: result.username,
      password: result.password,
    };
  }

  async getTotp(selection: ItemSelection): Promise<TotpCode> {
    const result = await this.runAuthorized("get_totp", {
      url: selection.url,
      id: selection.id,
      revision: selection.revision,
    });
    if (typeof result.code !== "string" || typeof result.expiresAt !== "number") {
      throw new NativeBridgeError("INVALID_RESPONSE", "Missing TOTP fields.");
    }
    return {
      code: result.code,
      expiresAt: result.expiresAt,
    };
  }

  async pair(options?: PairOptions): Promise<BackendStatus> {
    const code = options?.code ?? generatePairingCode(this.randomBytes);
    if (!PAIRING_CODE_RE.test(code)) {
      throw new NativeBridgeError("bad_request", "Pairing code must be 6 digits.");
    }
    const label = sanitizeLabel(options?.label ?? this.defaultLabel);

    const grant = await this.enqueue(async () => {
      this.disconnect();
      this.openPort();
      const result = await this.sendRaw("pair", { label, code });
      if (typeof result.clientId !== "string" || !result.clientId || typeof result.token !== "string") {
        throw new NativeBridgeError("INVALID_RESPONSE", "Missing pairing credentials.");
      }
      const tokenBytes = base64UrlDecode(result.token);
      const validLength = tokenBytes.byteLength === 32;
      zeroBytes(tokenBytes);
      if (!validLength) {
        throw new NativeBridgeError("INVALID_RESPONSE", "Invalid pairing token length.");
      }

      const nextGrant: NativeBridgeGrant = {
        clientId: result.clientId,
        token: result.token,
        label,
        pairedAt: new Date().toISOString(),
      };
      await this.saveGrant(nextGrant);
      return nextGrant;
    });

    try {
      const statusResult = await this.runAuthorizedWithGrant(grant, "status", {});
      return this.parseStatusResult(statusResult);
    } catch (err) {
      if (err instanceof NativeBridgeError && err.code === "DISCONNECTED") {
        return this.makeStatus("disconnected");
      }
      throw err;
    }
  }

  async unpair(): Promise<BackendStatus> {
    await this.enqueue(async () => {
      this.disconnect();
      await this.clearGrant();
    });
    return this.makeStatus("signed_out");
  }

  private makeStatus(
    state: VaultState,
    accountLabel?: string,
    unlockMethods: UnlockMethod[] = [],
  ): BackendStatus {
    return {
      mode: this.mode,
      state,
      ...(accountLabel ? { accountLabel } : {}),
      unlockMethods,
      capabilities: { ...NATIVE_BRIDGE_CAPABILITIES },
    };
  }

  private parseStatusResult(result: Record<string, unknown>): BackendStatus {
    const rawState = typeof result.state === "string" ? result.state : "";
    const state: VaultState = VALID_DESKTOP_STATES.has(rawState as VaultState)
      ? (rawState as VaultState)
      : "disconnected";
    const accountLabel =
      typeof result.label === "string" && result.label.length > 0 ? result.label : undefined;
    const unlockMethods: UnlockMethod[] = [];
    if (Array.isArray(result.unlockMethods)) {
      for (const method of result.unlockMethods) {
        if (typeof method === "string" && VALID_UNLOCK_METHODS.has(method as UnlockMethod)) {
          unlockMethods.push(method as UnlockMethod);
        }
      }
    }
    return this.makeStatus(state, accountLabel, unlockMethods);
  }

  private async loadGrant(): Promise<NativeBridgeGrant | null> {
    const stored = await this.localStorage.get(NATIVE_BRIDGE_GRANT_KEY);
    const raw = stored[NATIVE_BRIDGE_GRANT_KEY];
    if (!isRecord(raw)) {
      return null;
    }
    if (
      typeof raw.clientId !== "string" ||
      !raw.clientId ||
      typeof raw.token !== "string" ||
      !raw.token
    ) {
      return null;
    }
    return {
      clientId: raw.clientId,
      token: raw.token,
      label: typeof raw.label === "string" ? raw.label : this.defaultLabel,
      pairedAt: typeof raw.pairedAt === "string" ? raw.pairedAt : "",
    };
  }

  private async saveGrant(grant: NativeBridgeGrant): Promise<void> {
    await this.localStorage.set({ [NATIVE_BRIDGE_GRANT_KEY]: grant });
  }

  private async clearGrant(): Promise<void> {
    await this.localStorage.remove(NATIVE_BRIDGE_GRANT_KEY);
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const next = this.requestQueue.catch(() => {}).then(async () => {
      this.clearIdleTimer();
      try {
        return await task();
      } finally {
        this.scheduleIdleDisconnect();
      }
    });
    this.requestQueue = next.then(
      () => {},
      () => {},
    );
    return next;
  }

  private clearIdleTimer(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
  }

  private scheduleIdleDisconnect(): void {
    this.clearIdleTimer();
    if (this.idleTimeoutMs <= 0 || !this.port) {
      return;
    }
    this.idleTimer = setTimeout(() => {
      this.idleTimer = null;
      if (!this.pending) {
        this.disconnect();
      }
    }, this.idleTimeoutMs);
  }

  private openPort(): void {
    if (this.port) {
      return;
    }
    let port: NativePort;
    try {
      port = this.connectNative(this.hostName);
    } catch (err) {
      if (err instanceof TypeError) {
        throw new NativeBridgeError(
          "DISCONNECTED",
          "Native messaging is initializing. Reopen GoVault Settings or reload the extension to connect.",
        );
      }
      throw new NativeBridgeError("DISCONNECTED");
    }
    this.port = port;
    this.authenticated = false;
    port.onMessage.addListener(this.onPortMessage);
    port.onDisconnect.addListener(this.onPortDisconnect);
  }

  private teardownPort(error: Error): void {
    this.clearIdleTimer();
    const port = this.port;
    this.port = null;
    this.authenticated = false;

    if (port) {
      try {
        port.onMessage.removeListener(this.onPortMessage);
        port.onDisconnect.removeListener(this.onPortDisconnect);
      } catch {
        // Ignore listener removal errors on closed ports.
      }
      try {
        port.disconnect();
      } catch {
        // Ignore disconnect errors on already closed ports.
      }
    }

    const pending = this.pending;
    this.pending = null;
    if (pending) {
      pending.reject(error);
    }
  }

  private handleMessage(message: unknown): void {
    const pending = this.pending;
    if (!pending) {
      return;
    }
    this.pending = null;

    if (!isRecord(message) || message.v !== 1 || message.id !== pending.id) {
      const err = new NativeBridgeError("INVALID_RESPONSE");
      this.teardownPort(err);
      pending.reject(err);
      return;
    }

    const hasResult = isRecord(message.result);
    const hasError = isRecord(message.error) && typeof message.error.code === "string";

    if (hasResult === hasError) {
      const err = new NativeBridgeError("INVALID_RESPONSE");
      this.teardownPort(err);
      pending.reject(err);
      return;
    }

    if (hasError) {
      const rawCode = (message.error as { code: string }).code;
      const code: NativeBridgeErrorCode = isKnownDesktopErrorCode(rawCode)
        ? rawCode
        : "internal";
      pending.reject(new NativeBridgeError(code));
      return;
    }

    pending.resolve(message.result as Record<string, unknown>);
  }

  private sendRaw(op: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
    const port = this.port;
    if (!port) {
      return Promise.reject(new NativeBridgeError("DISCONNECTED"));
    }
    if (this.pending) {
      return Promise.reject(new NativeBridgeError("busy"));
    }

    const id = String(++this.requestCounter);
    return new Promise<Record<string, unknown>>((resolve, reject) => {
      this.pending = { id, resolve, reject };
      try {
        port.postMessage({ v: 1, id, op, args });
      } catch {
        this.teardownPort(new NativeBridgeError("DISCONNECTED"));
      }
    });
  }

  private async authenticatePort(grant: NativeBridgeGrant): Promise<void> {
    const hmacKey = await deriveHmacKey(grant.token);
    const clientNonceBytes = this.randomBytes(32);
    const clientNonce = base64UrlEncode(clientNonceBytes);
    zeroBytes(clientNonceBytes);

    let beginResult: Record<string, unknown>;
    try {
      beginResult = await this.sendRaw("auth", {
        clientId: grant.clientId,
        clientNonce,
      });
    } catch (err) {
      if (err instanceof NativeBridgeError && err.code === "unauthorized") {
        await this.clearGrant();
        this.disconnect();
      }
      throw err;
    }

    const serverNonce = beginResult.serverNonce;
    const serverProof = beginResult.serverProof;
    if (typeof serverNonce !== "string" || typeof serverProof !== "string") {
      this.disconnect();
      throw new NativeBridgeError("AUTH_FAILED", "Incomplete authentication challenge.");
    }

    let decodedServerNonce: Uint8Array<ArrayBuffer>;
    let decodedServerProof: Uint8Array<ArrayBuffer>;
    try {
      decodedServerNonce = base64UrlDecode(serverNonce);
      decodedServerProof = base64UrlDecode(serverProof);
    } catch {
      this.disconnect();
      throw new NativeBridgeError("AUTH_FAILED", "Malformed authentication challenge.");
    }

    const validLengths =
      decodedServerNonce.byteLength === 32 && decodedServerProof.byteLength === 32;
    zeroBytes(decodedServerNonce);
    if (!validLengths) {
      zeroBytes(decodedServerProof);
      this.disconnect();
      throw new NativeBridgeError("AUTH_FAILED", "Invalid authentication challenge length.");
    }

    const expectedServerMac = await computeAuthProof(
      hmacKey,
      "server",
      grant.clientId,
      clientNonce,
      serverNonce,
    );
    const serverVerified = constantTimeEqual(expectedServerMac, decodedServerProof);
    zeroBytes(expectedServerMac);
    zeroBytes(decodedServerProof);

    if (!serverVerified) {
      this.disconnect();
      throw new NativeBridgeError("AUTH_FAILED");
    }

    const clientMac = await computeAuthProof(
      hmacKey,
      "client",
      grant.clientId,
      clientNonce,
      serverNonce,
    );
    const clientProof = base64UrlEncode(clientMac);
    zeroBytes(clientMac);

    try {
      await this.sendRaw("auth", {
        clientId: grant.clientId,
        clientProof,
      });
    } catch (err) {
      if (err instanceof NativeBridgeError && err.code === "unauthorized") {
        await this.clearGrant();
        this.disconnect();
      }
      throw err;
    }

    this.authenticated = true;
  }

  private async runAuthorized(
    op: string,
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const grant = await this.loadGrant();
    if (!grant) {
      throw new NativeBridgeError("NOT_PAIRED");
    }
    return this.runAuthorizedWithGrant(grant, op, args);
  }

  private runAuthorizedWithGrant(
    grant: NativeBridgeGrant,
    op: string,
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    return this.enqueue(async () => {
      if (!this.port) {
        this.openPort();
      }
      if (!this.authenticated) {
        await this.authenticatePort(grant);
      }
      try {
        return await this.sendRaw(op, args);
      } catch (err) {
        if (err instanceof NativeBridgeError && err.code === "unauthorized") {
          await this.clearGrant();
          this.disconnect();
        }
        throw err;
      }
    });
  }
}
