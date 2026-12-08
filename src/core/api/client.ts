import { base64Encode, utf8Encode } from "../crypto/bytes";
import type { CipherRecord, FolderRecord } from "../crypto/cipher";
import { KdfType, normalizeEmail, validateKdf, type KdfConfig } from "../crypto/kdf";
import { resolveEndpoints, type ServerEndpointInput, type ServerEndpoints } from "./endpoints";

export const BITWARDEN_CLIENT_VERSION = "2026.11.0";

export const DeviceType = {
  ChromeExtension: 2,
  FirefoxExtension: 3,
} as const;

export type DeviceType = (typeof DeviceType)[keyof typeof DeviceType];

export const TwoFactorProvider = {
  Authenticator: 0,
  Email: 1,
  Duo: 2,
  YubiKey: 3,
  U2F: 4,
  Remember: 5,
  OrganizationDuo: 6,
  WebAuthn: 7,
} as const;

export type TwoFactorProvider = (typeof TwoFactorProvider)[keyof typeof TwoFactorProvider];

export const PHASE1_TWO_FACTOR_PROVIDERS: readonly TwoFactorProvider[] = [
  TwoFactorProvider.Authenticator,
  TwoFactorProvider.Email,
];

export type ApiErrorCode =
  | "REDIRECT_REFUSED"
  | "NETWORK_ERROR"
  | "UNAUTHORIZED"
  | "AUTH_EXPIRED"
  | "INVALID_NEW_DEVICE_OTP"
  | "INVALID_RESPONSE"
  | "HTTP_ERROR";

export interface ApiErrorOptions {
  status?: number;
  oauthError?: string;
  body?: string;
  cause?: unknown;
}

export class ApiError extends Error {
  readonly code: ApiErrorCode;
  readonly status?: number;
  readonly oauthError?: string;
  readonly body?: string;

  constructor(code: ApiErrorCode, message: string, options: ApiErrorOptions = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "ApiError";
    this.code = code;
    this.status = options.status;
    this.oauthError = options.oauthError;
    this.body = options.body;
  }
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface ApiClientConfig {
  endpoints: ServerEndpoints | ServerEndpointInput | string;
  deviceIdentifier: string;
  deviceName: string;
  deviceType: DeviceType;
  clientId?: string;
  clientName?: string;
  clientVersion?: string;
  fetch?: FetchLike;
}

export interface TwoFactorLogin {
  provider: TwoFactorProvider;
  token: string;
  remember?: boolean;
}

export interface TwoFactorChallenge {
  providers: TwoFactorProvider[];
  supportedProviders: TwoFactorProvider[];
  emailHint?: string;
  providerData: Record<number, unknown>;
}

export interface PasswordLoginParams {
  email: string;
  masterPasswordHash: string;
  twoFactor?: TwoFactorLogin;
  newDeviceOtp?: string;
}

export interface MasterPasswordUnlockKdf {
  KdfType: number;
  Iterations: number;
  Memory?: number | null;
  Parallelism?: number | null;
}

export interface MasterPasswordUnlock {
  Kdf?: MasterPasswordUnlockKdf | null;
  MasterKeyEncryptedUserKey?: string | null;
  MasterKeyWrappedUserKey?: string | null;
  Salt?: string | null;
}

export interface UserDecryptionOptions {
  HasMasterPassword?: boolean;
  MasterPasswordUnlock?: MasterPasswordUnlock | null;
  [key: string]: unknown;
}

export interface TokenResponse {
  access_token: string;
  expires_in: number;
  token_type: string;
  refresh_token?: string;
  Key?: string;
  PrivateKey?: string;
  Kdf?: number;
  KdfIterations?: number;
  KdfMemory?: number | null;
  KdfParallelism?: number | null;
  TwoFactorToken?: string;
  ForcePasswordReset?: boolean;
  UserDecryptionOptions?: UserDecryptionOptions | null;
  [key: string]: unknown;
}

export type LoginResult =
  | { status: "authenticated"; token: TokenResponse }
  | { status: "two_factor_required"; challenge: TwoFactorChallenge; message?: string }
  | { status: "new_device_required"; message: string };

export interface AuthTokens {
  accessToken: string;
  refreshToken?: string | null;
}

export interface AuthenticatedResult<T> {
  data: T;
  refreshedToken?: TokenResponse;
}

export interface SyncProfileOrganization {
  id: string;
  name?: string | null;
  key?: string | null;
  enabled?: boolean;
  status?: number;
  type?: number;
  [key: string]: unknown;
}

export interface SyncProfile {
  id: string;
  email: string;
  name?: string | null;
  key?: string | null;
  privateKey?: string | null;
  organizations?: SyncProfileOrganization[] | null;
  [key: string]: unknown;
}

export interface SyncCollection {
  id: string;
  organizationId?: string | null;
  name?: string | null;
  [key: string]: unknown;
}

export interface SyncPolicy {
  id: string;
  organizationId?: string | null;
  type: number;
  enabled: boolean;
  data?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface SyncGlobalEquivalentDomain {
  type: number;
  domains?: string[] | null;
  excluded?: boolean;
  [key: string]: unknown;
}

export interface SyncDomains {
  equivalentDomains?: string[][] | null;
  globalEquivalentDomains?: SyncGlobalEquivalentDomain[] | null;
  [key: string]: unknown;
}

export interface RawSyncPayload {
  profile: SyncProfile;
  folders?: FolderRecord[] | null;
  ciphers?: CipherRecord[] | null;
  collections?: SyncCollection[] | null;
  policies?: SyncPolicy[] | null;
  domains?: SyncDomains | null;
  [key: string]: unknown;
}

const NEW_DEVICE_REQUIRED_MESSAGE = "new device verification required";
const NEW_DEVICE_INVALID_OTP_MESSAGE = "invalid new device otp";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getCaseInsensitive(obj: Record<string, unknown>, key: string): unknown {
  const target = key.toLowerCase();
  for (const [k, v] of Object.entries(obj)) {
    if (k.toLowerCase() === target) {
      return v;
    }
  }
  return undefined;
}

function base64UrlEncodeUtf8(value: string): string {
  return base64Encode(utf8Encode(value))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function isServerEndpoints(value: unknown): value is ServerEndpoints {
  return (
    isRecord(value) &&
    typeof value.preset === "string" &&
    typeof value.baseUrl === "string" &&
    typeof value.apiUrl === "string" &&
    typeof value.identityUrl === "string" &&
    typeof value.webVaultUrl === "string"
  );
}

function parseJsonBody(text: string): unknown {
  if (!text.trim()) {
    return undefined;
  }
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function parseTwoFactorChallenge(
  parsed: Record<string, unknown>,
): { challenge: TwoFactorChallenge; message?: string } | null {
  const listRaw = getCaseInsensitive(parsed, "twoFactorProviders");
  const dataRaw = getCaseInsensitive(parsed, "twoFactorProviders2");
  if (listRaw === undefined && dataRaw === undefined) {
    return null;
  }

  const providerData: Record<number, unknown> = {};
  const providerSet = new Set<TwoFactorProvider>();

  if (isRecord(dataRaw)) {
    for (const [key, value] of Object.entries(dataRaw)) {
      const id = Number.parseInt(key.trim(), 10);
      if (Number.isInteger(id)) {
        providerData[id] = value;
      }
    }
  }

  if (Array.isArray(listRaw)) {
    for (const item of listRaw) {
      const id =
        typeof item === "number"
          ? item
          : typeof item === "string"
            ? Number.parseInt(item.trim(), 10)
            : Number.NaN;
      if (Number.isInteger(id)) {
        providerSet.add(id as TwoFactorProvider);
      }
    }
  }

  if (providerSet.size === 0) {
    for (const key of Object.keys(providerData)) {
      providerSet.add(Number.parseInt(key, 10) as TwoFactorProvider);
    }
  }

  const providers = Array.from(providerSet).sort((a, b) => a - b);
  if (providers.length === 0) {
    return null;
  }
  const supportedProviders = providers.filter((p) => PHASE1_TWO_FACTOR_PROVIDERS.includes(p));

  let emailHint: string | undefined;
  const emailData = providerData[TwoFactorProvider.Email];
  if (isRecord(emailData)) {
    const emailValue = getCaseInsensitive(emailData, "email");
    if (typeof emailValue === "string" && emailValue.trim()) {
      emailHint = emailValue;
    }
  }

  const desc = getCaseInsensitive(parsed, "error_description");
  const message = typeof desc === "string" && desc.trim() ? desc : undefined;

  return {
    challenge: {
      providers,
      supportedProviders,
      emailHint,
      providerData,
    },
    message,
  };
}

function extractErrorMessage(parsed: unknown, status: number): {
  message: string;
  oauthError?: string;
} {
  if (isRecord(parsed)) {
    const errorModel = getCaseInsensitive(parsed, "errorModel");
    const modelMessage = isRecord(errorModel) ? getCaseInsensitive(errorModel, "message") : undefined;
    const messageField = getCaseInsensitive(parsed, "message");
    const errorDesc = getCaseInsensitive(parsed, "error_description");
    const errorCode = getCaseInsensitive(parsed, "error");
    const oauthError = typeof errorCode === "string" && errorCode ? errorCode : undefined;

    for (const candidate of [messageField, modelMessage, errorDesc, errorCode]) {
      if (typeof candidate === "string" && candidate.trim()) {
        return { message: candidate.trim(), oauthError };
      }
    }
    return { message: `Request failed with HTTP ${status}.`, oauthError };
  }

  return { message: `Request failed with HTTP ${status}.` };
}

function parseKdfResponse(parsed: unknown): KdfConfig {
  if (!isRecord(parsed)) {
    throw new ApiError("INVALID_RESPONSE", "Server returned an invalid prelogin response.");
  }

  const kdf = getCaseInsensitive(parsed, "kdf");
  const iterations = getCaseInsensitive(parsed, "kdfIterations");
  const memory = getCaseInsensitive(parsed, "kdfMemory");
  const parallelism = getCaseInsensitive(parsed, "kdfParallelism");

  if (typeof kdf !== "number" || typeof iterations !== "number") {
    throw new ApiError("INVALID_RESPONSE", "Server returned incomplete KDF parameters.");
  }

  const config: KdfConfig = {
    type: kdf as KdfType,
    iterations,
    ...(typeof memory === "number" ? { memory } : {}),
    ...(typeof parallelism === "number" ? { parallelism } : {}),
  };

  try {
    validateKdf(config);
  } catch (err) {
    throw new ApiError(
      "INVALID_RESPONSE",
      err instanceof Error ? err.message : "Invalid KDF parameters.",
      { cause: err },
    );
  }

  return config;
}

function parseTokenResponse(parsed: unknown): TokenResponse {
  if (!isRecord(parsed) || typeof parsed.access_token !== "string" || !parsed.access_token) {
    throw new ApiError("INVALID_RESPONSE", "Server returned an invalid token response.");
  }
  return parsed as TokenResponse;
}

export class ApiClient {
  readonly endpoints: ServerEndpoints;
  private readonly deviceIdentifier: string;
  private readonly deviceName: string;
  private readonly deviceType: DeviceType;
  private readonly clientId: string;
  private readonly clientName: string;
  private readonly clientVersion: string;
  private readonly fetchFn: FetchLike;

  constructor(config: ApiClientConfig) {
    this.endpoints = isServerEndpoints(config.endpoints)
      ? { ...config.endpoints }
      : resolveEndpoints(config.endpoints);
    this.deviceIdentifier = config.deviceIdentifier;
    this.deviceName = config.deviceName;
    this.deviceType = config.deviceType;
    this.clientId = config.clientId ?? "browser";
    this.clientName = config.clientName ?? "browser";
    this.clientVersion = config.clientVersion ?? BITWARDEN_CLIENT_VERSION;
    this.fetchFn = config.fetch ?? globalThis.fetch.bind(globalThis);
  }

  async prelogin(email: string): Promise<KdfConfig> {
    const body = JSON.stringify({ email: normalizeEmail(email) });
    const raw = await this.requestJson(
      "POST",
      `${this.endpoints.identityUrl}/accounts/prelogin`,
      {
        contentType: "application/json",
        // Bitwarden Cloud WAF returns fallback KDF settings for non-Electron browser headers.
        headers: { "Bitwarden-Client-Name": "cli" },
        body,
      },
    );
    return parseKdfResponse(raw);
  }

  async loginWithPassword(params: PasswordLoginParams): Promise<LoginResult> {
    const normalizedEmail = normalizeEmail(params.email);
    const form = new URLSearchParams({
      grant_type: "password",
      username: normalizedEmail,
      password: params.masterPasswordHash,
      scope: "api offline_access",
      client_id: this.clientId,
      deviceIdentifier: this.deviceIdentifier,
      deviceName: this.deviceName,
      deviceType: String(this.deviceType),
    });

    if (params.twoFactor) {
      form.set("twoFactorProvider", String(params.twoFactor.provider));
      form.set("twoFactorToken", params.twoFactor.token.replace(/\s+/g, ""));
      form.set("twoFactorRemember", params.twoFactor.remember ? "1" : "0");
    }

    const otp = params.newDeviceOtp?.replace(/\s+/g, "");
    if (otp) {
      form.set("newDeviceOtp", otp);
    }

    const response = await this.send(
      "POST",
      `${this.endpoints.identityUrl}/connect/token`,
      {
        contentType: "application/x-www-form-urlencoded",
        headers: { "Auth-Email": base64UrlEncodeUtf8(normalizedEmail) },
        body: form.toString(),
      },
    );

    const text = await response.text();
    const parsed = parseJsonBody(text);

    if (response.status >= 200 && response.status < 300) {
      return { status: "authenticated", token: parseTokenResponse(parsed) };
    }

    if (response.status === 400 && isRecord(parsed)) {
      const twoFactor = parseTwoFactorChallenge(parsed);
      if (twoFactor) {
        return {
          status: "two_factor_required",
          challenge: twoFactor.challenge,
          message: twoFactor.message,
        };
      }

      const errorModel = getCaseInsensitive(parsed, "errorModel");
      const modelMessage = isRecord(errorModel)
        ? getCaseInsensitive(errorModel, "message")
        : undefined;
      const normalizedMessage =
        typeof modelMessage === "string" ? modelMessage.trim().toLowerCase() : "";
      const oauthError = getCaseInsensitive(parsed, "error");

      if (normalizedMessage === NEW_DEVICE_REQUIRED_MESSAGE) {
        return {
          status: "new_device_required",
          message: String(modelMessage).trim(),
        };
      }

      if (normalizedMessage === NEW_DEVICE_INVALID_OTP_MESSAGE) {
        throw new ApiError("INVALID_NEW_DEVICE_OTP", String(modelMessage).trim(), {
          status: response.status,
          oauthError: typeof oauthError === "string" ? oauthError : undefined,
          body: text,
        });
      }
    }

    throw this.buildHttpError(response.status, parsed, text);
  }

  async sendEmailTwoFactor(email: string, masterPasswordHash: string): Promise<void> {
    await this.requestText("POST", `${this.endpoints.apiUrl}/two-factor/send-email-login`, {
      contentType: "application/json",
      body: JSON.stringify({
        email: normalizeEmail(email),
        masterPasswordHash,
        deviceIdentifier: this.deviceIdentifier,
      }),
    });
  }

  async resendNewDeviceOtp(email: string, masterPasswordHash: string): Promise<void> {
    await this.requestText("POST", `${this.endpoints.apiUrl}/accounts/resend-new-device-otp`, {
      contentType: "application/json",
      headers: { "Device-Identifier": this.deviceIdentifier },
      body: JSON.stringify({
        email: normalizeEmail(email),
        masterPasswordHash,
      }),
    });
  }

  async refreshToken(refreshToken: string): Promise<TokenResponse> {
    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: this.clientId,
    });

    const raw = await this.requestJson("POST", `${this.endpoints.identityUrl}/connect/token`, {
      contentType: "application/x-www-form-urlencoded",
      body: form.toString(),
    });
    return parseTokenResponse(raw);
  }

  async executeAuthenticated<T>(
    tokens: AuthTokens,
    operation: (accessToken: string) => Promise<T>,
    onRefreshed?: (token: TokenResponse) => void | Promise<void>,
  ): Promise<AuthenticatedResult<T>> {
    try {
      const data = await operation(tokens.accessToken);
      return { data };
    } catch (err) {
      if (!(err instanceof ApiError) || err.code !== "UNAUTHORIZED") {
        throw err;
      }
    }

    if (!tokens.refreshToken) {
      throw new ApiError("AUTH_EXPIRED", "Session expired. Sign in again.", { status: 401 });
    }

    let refreshedToken: TokenResponse;
    try {
      refreshedToken = await this.refreshToken(tokens.refreshToken);
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.code === "UNAUTHORIZED" || (err.code === "HTTP_ERROR" && (err.status === 400 || err.status === 401)))
      ) {
        throw new ApiError("AUTH_EXPIRED", "Session expired. Sign in again.", {
          status: err.status,
          oauthError: err.oauthError,
          cause: err,
        });
      }
      throw err;
    }

    await onRefreshed?.(refreshedToken);

    try {
      const data = await operation(refreshedToken.access_token);
      return { data, refreshedToken };
    } catch (err) {
      if (err instanceof ApiError && err.code === "UNAUTHORIZED") {
        throw new ApiError("AUTH_EXPIRED", "Session expired. Sign in again.", {
          status: 401,
          cause: err,
        });
      }
      throw err;
    }
  }

  async getRevisionDate(accessToken: string): Promise<string | null> {
    const text = (
      await this.requestText("GET", `${this.endpoints.apiUrl}/accounts/revision-date`, {
        accessToken,
      })
    ).trim();

    if (!text || text === "null") {
      return null;
    }

    const parsed = parseJsonBody(text);
    if (typeof parsed === "number" && Number.isFinite(parsed)) {
      const date = new Date(parsed);
      if (!Number.isNaN(date.getTime())) {
        return date.toISOString();
      }
    }
    if (typeof parsed === "string") {
      const time = Date.parse(parsed);
      if (!Number.isNaN(time)) {
        return new Date(time).toISOString();
      }
    }

    throw new ApiError("INVALID_RESPONSE", "Server returned an invalid revision date.");
  }

  async sync(accessToken: string): Promise<RawSyncPayload> {
    const raw = await this.requestJson("GET", `${this.endpoints.apiUrl}/sync`, {
      accessToken,
    });
    if (!isRecord(raw) || !isRecord(raw.profile)) {
      throw new ApiError("INVALID_RESPONSE", "Server returned an invalid sync payload.");
    }
    return raw as RawSyncPayload;
  }

  async createCipher(
    accessToken: string,
    payload: Record<string, unknown>,
  ): Promise<CipherRecord> {
    const raw = await this.requestJson("POST", `${this.endpoints.apiUrl}/ciphers`, {
      accessToken,
      contentType: "application/json",
      body: JSON.stringify(payload),
    });
    if (!isRecord(raw) || typeof raw.id !== "string" || !raw.id) {
      throw new ApiError("INVALID_RESPONSE", "Server returned an invalid cipher response.");
    }
    return raw as CipherRecord;
  }

  async updateCipher(
    accessToken: string,
    id: string,
    payload: Record<string, unknown>,
  ): Promise<CipherRecord> {
    const raw = await this.requestJson(
      "PUT",
      `${this.endpoints.apiUrl}/ciphers/${encodeURIComponent(id)}`,
      {
        accessToken,
        contentType: "application/json",
        body: JSON.stringify(payload),
      },
    );
    if (!isRecord(raw) || typeof raw.id !== "string" || !raw.id) {
      throw new ApiError("INVALID_RESPONSE", "Server returned an invalid cipher response.");
    }
    return raw as CipherRecord;
  }

  async softDeleteCipher(accessToken: string, id: string): Promise<void> {
    await this.requestText(
      "PUT",
      `${this.endpoints.apiUrl}/ciphers/${encodeURIComponent(id)}/delete`,
      { accessToken },
    );
  }

  private async requestJson(
    method: string,
    url: string,
    options: {
      contentType?: string;
      accessToken?: string;
      headers?: Record<string, string>;
      body?: string;
    } = {},
  ): Promise<unknown> {
    const text = await this.requestText(method, url, options);
    const parsed = parseJsonBody(text);
    if (parsed === undefined) {
      throw new ApiError("INVALID_RESPONSE", "Server returned invalid JSON.");
    }
    return parsed;
  }

  private async requestText(
    method: string,
    url: string,
    options: {
      contentType?: string;
      accessToken?: string;
      headers?: Record<string, string>;
      body?: string;
    } = {},
  ): Promise<string> {
    const response = await this.send(method, url, options);
    const text = await response.text();
    if (response.status >= 200 && response.status < 300) {
      return text;
    }
    throw this.buildHttpError(response.status, parseJsonBody(text), text);
  }

  private async send(
    method: string,
    url: string,
    options: {
      contentType?: string;
      accessToken?: string;
      headers?: Record<string, string>;
      body?: string;
    },
  ): Promise<Response> {
    const headers = new Headers({
      Accept: "application/json",
      "Bitwarden-Client-Name": this.clientName,
      "Bitwarden-Client-Version": this.clientVersion,
      "Device-Type": String(this.deviceType),
    });

    if (options.contentType) {
      headers.set("Content-Type", options.contentType);
    }
    if (options.accessToken) {
      headers.set("Authorization", `Bearer ${options.accessToken}`);
    }
    if (options.headers) {
      for (const [key, value] of Object.entries(options.headers)) {
        headers.set(key, value);
      }
    }

    let response: Response;
    try {
      response = await this.fetchFn(url, {
        method,
        headers,
        body: options.body,
        redirect: "manual",
      });
    } catch (err) {
      throw new ApiError("NETWORK_ERROR", "Unable to reach the server.", { cause: err });
    }

    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      throw new ApiError(
        "REDIRECT_REFUSED",
        "Server redirected the request. Configure the final server URL in settings.",
        { status: response.status },
      );
    }

    return response;
  }

  private buildHttpError(status: number, parsed: unknown, body: string): ApiError {
    if (status === 401) {
      return new ApiError("UNAUTHORIZED", "Authentication required.", { status, body });
    }
    const { message, oauthError } = extractErrorMessage(parsed, status);
    return new ApiError("HTTP_ERROR", message, { status, oauthError, body });
  }
}
