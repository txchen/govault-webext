import {
  ApiClient,
  ApiError,
  type DeviceType,
  type FetchLike,
  type RawSyncPayload,
  type SyncCollection,
  type TokenResponse,
  type TwoFactorChallenge,
  type TwoFactorLogin,
} from "../api/client";
import { resolveEndpoints, type ServerEndpointInput } from "../api/endpoints";
import { constantTimeEqual, zeroBytes } from "../crypto/bytes";
import {
  CipherType,
  decryptCipher,
  decryptCiphers,
  encryptCipher,
  isUnsupportedV2Cipher,
  type CipherFido2CredentialWire,
  type CipherRecord,
  type CipherUriWire,
} from "../crypto/cipher";
import { deriveMasterKey, deriveMasterPasswordHash, normalizeEmail } from "../crypto/kdf";
import { unwrapOrganizationKeys } from "../crypto/rsa";
import {
  CryptoError,
  decryptUserKey,
  symmetricKeyToBytes,
  zeroSymmetricKey,
  type SymmetricKey,
} from "../crypto/symmetric";
import {
  clearAutoLock,
  scheduleAutoLock,
  SessionStore,
  SettingsStore,
  zeroUnlockedSession,
  type AlarmScheduler,
  type UnlockedSession,
  type UserSettings,
} from "../session/session";
import {
  MAX_ACCOUNTS,
  SnapshotStore,
  formatAccountLabel,
  makeAccountKey,
  type KeyValueStorage,
  type VaultSnapshot,
} from "../storage/snapshot";
import { generateTotpFromRaw } from "../totp/totp";
import {
  buildEquivalentDomainMap,
  extractHostname,
  filterMatchingCiphers,
  isFillableLoginCipher,
  matchesCipher,
  resolveDefaultUriMatchMode,
  type UriMatchOptions,
} from "../uri/match";
import type {
  AccountSummary,
  BackendCapabilities,
  BackendStatus,
  CipherCard,
  CipherDetail,
  CipherIdentity,
  CipherPasskeySummary,
  CipherSummary,
  CipherUri,
  CreateLoginInput,
  ItemSelection,
  LoginSecret,
  MatchSummary,
  TotpCode,
  UpdateLoginInput,
  VaultBackend,
} from "./types";

export type BackendErrorCode =
  | "SIGNED_OUT"
  | "LOCKED"
  | "NOT_FOUND"
  | "ORIGIN_MISMATCH"
  | "REVISION_MISMATCH"
  | "PASSWORD_HIDDEN"
  | "REPROMPT_REQUIRED"
  | "READ_ONLY"
  | "UNSUPPORTED_CIPHER"
  | "NO_TOTP"
  | "INVALID_INPUT"
  | "ACCOUNT_LIMIT";

export interface StoredPasskeyRecord {
  cipherId: string;
  itemName: string;
  reprompt: boolean;
  credential: CipherFido2CredentialWire;
}

export interface PasskeyTargetRecord {
  cipherId: string;
  revision: string;
  name: string;
  username: string;
}

export interface SavePasskeyInput {
  targetCipherId?: string;
  name: string;
  username?: string;
  origin: string;
  credential: CipherFido2CredentialWire;
}

export class BackendError extends Error {
  readonly code: BackendErrorCode;

  constructor(code: BackendErrorCode, message: string) {
    super(message);
    this.name = "BackendError";
    this.code = code;
  }
}

export interface StandaloneBackendOptions {
  snapshotStore: SnapshotStore;
  sessionStore: SessionStore;
  settingsStore: SettingsStore;
  localStorage?: KeyValueStorage;
  deviceType: DeviceType;
  deviceName?: string;
  alarms?: AlarmScheduler;
  fetch?: FetchLike;
  now?: () => number;
  generateDeviceId?: () => string;
  onLock?: () => void;
}

export interface LoginInput {
  server: ServerEndpointInput | string;
  email: string;
  masterPassword: string;
  twoFactor?: TwoFactorLogin;
  newDeviceOtp?: string;
}

export interface VerificationChallengeInput {
  server: ServerEndpointInput | string;
  email: string;
  masterPassword: string;
}

export type StandaloneLoginResult =
  | { status: "authenticated"; backendStatus: BackendStatus }
  | { status: "two_factor_required"; challenge: TwoFactorChallenge; message?: string }
  | { status: "new_device_required"; message: string };

export type LoginSaveDecision =
  | { action: "none" }
  | {
      action: "create";
      host: string;
      itemName: string;
      uri: string;
      username: string;
      password: string;
    }
  | {
      action: "update";
      cipherId: string;
      host: string;
      itemName: string;
      username: string;
      password: string;
    };

interface UnlockedCache {
  accountKey: string;
  session: UnlockedSession;
  snapshot: VaultSnapshot;
  ciphers: CipherRecord[];
  ciphersById: Map<string, CipherRecord>;
  collectionsById: Map<string, SyncCollection>;
  equivalentDomains: Map<string, Set<string>>;
}

export const DEVICE_ID_STORAGE_KEY = "govault.deviceIdentifier.v1";

const STANDALONE_CAPABILITIES: Readonly<BackendCapabilities> = Object.freeze({
  canSearchAll: true,
  canViewCipherDetail: true,
  canEditVault: true,
  canSync: true,
  canLockLocally: true,
  canManageAuthLocally: true,
});

function extractProtectedKey(token: TokenResponse): string {
  const candidates = [
    token.Key,
    token.UserDecryptionOptions?.MasterPasswordUnlock?.MasterKeyEncryptedUserKey,
    token.UserDecryptionOptions?.MasterPasswordUnlock?.MasterKeyWrappedUserKey,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.length > 0) {
      return candidate;
    }
  }
  throw new BackendError("INVALID_INPUT", "Server token response did not include a protected user key.");
}

async function unwrapProfileOrgKeys(
  syncPayload: RawSyncPayload | null,
  userKey: SymmetricKey,
): Promise<Map<string, SymmetricKey>> {
  const privateKey = syncPayload?.profile?.privateKey;
  const organizations = syncPayload?.profile?.organizations;
  if (!privateKey || !Array.isArray(organizations) || organizations.length === 0) {
    return new Map();
  }
  const withKeys = organizations.filter(
    (org) => typeof org.key === "string" && org.key.length > 0,
  );
  if (withKeys.length === 0) {
    return new Map();
  }
  return unwrapOrganizationKeys(privateKey, withKeys, userKey);
}

function isActiveCipher(cipher: CipherRecord): boolean {
  return cipher.deletedDate == null && cipher.archivedDate == null;
}

function isPasswordHidden(
  cipher: CipherRecord,
  collectionsById: ReadonlyMap<string, SyncCollection>,
): boolean {
  if (cipher.viewPassword === false) {
    return true;
  }
  const collectionIds = cipher.collectionIds;
  if (!Array.isArray(collectionIds) || collectionIds.length === 0) {
    return false;
  }
  let matched = 0;
  for (const id of collectionIds) {
    if (typeof id !== "string") {
      continue;
    }
    const collection = collectionsById.get(id);
    if (!collection) {
      continue;
    }
    matched++;
    if (collection.hidePasswords !== true) {
      return false;
    }
  }
  return matched > 0;
}

function isReadOnlyCipher(
  cipher: CipherRecord,
  collectionsById: ReadonlyMap<string, SyncCollection>,
): boolean {
  if (cipher.edit === false) {
    return true;
  }
  const collectionIds = cipher.collectionIds;
  if (!Array.isArray(collectionIds) || collectionIds.length === 0) {
    return false;
  }
  let matched = 0;
  for (const id of collectionIds) {
    if (typeof id !== "string") {
      continue;
    }
    const collection = collectionsById.get(id);
    if (!collection) {
      continue;
    }
    matched++;
    if (collection.readOnly !== true) {
      return false;
    }
  }
  return matched > 0;
}

function cipherSubtitle(cipher: CipherRecord): string {
  switch (cipher.type) {
    case CipherType.Login:
      return cipher.login?.username ?? "";
    case CipherType.Card:
      return cipher.card?.brand ?? cipher.card?.cardholderName ?? "";
    case CipherType.Identity:
      return cipher.identity?.email ?? cipher.identity?.username ?? "";
    default:
      return "";
  }
}

function compareText(a: string, b: string): number {
  return a.localeCompare(b, undefined, { sensitivity: "base" });
}

function sortCiphers(ciphers: CipherRecord[]): CipherRecord[] {
  return [...ciphers].sort((a, b) => {
    const favDiff = Number(Boolean(b.favorite)) - Number(Boolean(a.favorite));
    if (favDiff !== 0) {
      return favDiff;
    }
    const nameDiff = compareText(a.name ?? "", b.name ?? "");
    if (nameDiff !== 0) {
      return nameDiff;
    }
    return compareText(a.login?.username ?? "", b.login?.username ?? "");
  });
}

function cipherMatchesQuery(cipher: CipherRecord, queryLower: string): boolean {
  const fields: (string | null | undefined)[] = [
    cipher.name,
    cipher.notes,
    cipher.login?.username,
    cipher.card?.brand,
    cipher.card?.cardholderName,
    cipher.identity?.email,
    cipher.identity?.username,
    cipher.identity?.firstName,
    cipher.identity?.lastName,
  ];
  for (const field of fields) {
    if (typeof field === "string" && field.toLowerCase().includes(queryLower)) {
      return true;
    }
  }
  if (Array.isArray(cipher.login?.uris)) {
    for (const entry of cipher.login.uris) {
      if (typeof entry.uri === "string" && entry.uri.toLowerCase().includes(queryLower)) {
        return true;
      }
    }
  }
  return false;
}

function extractPasskeySummaries(cipher: CipherRecord): CipherPasskeySummary[] {
  const list = cipher.login?.fido2Credentials;
  if (!Array.isArray(list) || list.length === 0) {
    return [];
  }
  const out: CipherPasskeySummary[] = [];
  for (const entry of list) {
    if (!entry || typeof entry.credentialId !== "string" || !entry.credentialId) {
      continue;
    }
    out.push({
      credentialId: entry.credentialId,
      rpId: typeof entry.rpId === "string" ? entry.rpId : "",
      ...(typeof entry.userName === "string" && entry.userName ? { userName: entry.userName } : {}),
      ...(typeof entry.creationDate === "string" && entry.creationDate
        ? { creationDate: entry.creationDate }
        : {}),
    });
  }
  return out;
}

function toCipherSummary(
  cipher: CipherRecord,
  collectionsById: ReadonlyMap<string, SyncCollection>,
): CipherSummary {
  const hidden = isPasswordHidden(cipher, collectionsById);
  const hasPasskey =
    !hidden &&
    Array.isArray(cipher.login?.fido2Credentials) &&
    cipher.login.fido2Credentials.length > 0;
  return {
    id: cipher.id,
    revision: cipher.revisionDate ?? "",
    type: cipher.type,
    name: cipher.name ?? "",
    subtitle: cipherSubtitle(cipher),
    ...(cipher.folderId ? { folderId: cipher.folderId } : {}),
    ...(cipher.organizationId ? { organizationId: cipher.organizationId } : {}),
    favorite: Boolean(cipher.favorite),
    hasTotp: !hidden && Boolean(cipher.login?.totp),
    ...(hasPasskey ? { hasPasskey: true } : {}),
    reprompt: (cipher.reprompt ?? 0) !== 0,
  };
}

function toMatchSummary(
  cipher: CipherRecord,
  collectionsById: ReadonlyMap<string, SyncCollection>,
): MatchSummary {
  const hidden = isPasswordHidden(cipher, collectionsById);
  return {
    id: cipher.id,
    revision: cipher.revisionDate ?? "",
    name: cipher.name ?? "",
    username: cipher.login?.username ?? "",
    hasTotp: !hidden && Boolean(cipher.login?.totp),
    reprompt: (cipher.reprompt ?? 0) !== 0,
  };
}

function extractCard(cipher: CipherRecord): CipherCard | undefined {
  if (cipher.type !== CipherType.Card || !cipher.card) {
    return undefined;
  }
  const c = cipher.card;
  const card: CipherCard = {
    ...(c.cardholderName ? { cardholderName: c.cardholderName } : {}),
    ...(c.number ? { number: c.number } : {}),
    ...(c.brand ? { brand: c.brand } : {}),
    ...(c.expMonth ? { expMonth: c.expMonth } : {}),
    ...(c.expYear ? { expYear: c.expYear } : {}),
    ...(c.code ? { code: c.code } : {}),
  };
  return Object.keys(card).length > 0 ? card : undefined;
}

function extractIdentity(cipher: CipherRecord): CipherIdentity | undefined {
  if (cipher.type !== CipherType.Identity || !cipher.identity) {
    return undefined;
  }
  const id = cipher.identity;
  const identity: CipherIdentity = {
    ...(id.firstName ? { firstName: id.firstName } : {}),
    ...(id.middleName ? { middleName: id.middleName } : {}),
    ...(id.lastName ? { lastName: id.lastName } : {}),
    ...(id.email ? { email: id.email } : {}),
    ...(id.phone ? { phone: id.phone } : {}),
    ...(id.address1 ? { address1: id.address1 } : {}),
    ...(id.address2 ? { address2: id.address2 } : {}),
    ...(id.city ? { city: id.city } : {}),
    ...(id.state ? { state: id.state } : {}),
    ...(id.postalCode ? { postalCode: id.postalCode } : {}),
    ...(id.country ? { country: id.country } : {}),
    ...(id.company ? { company: id.company } : {}),
    ...(id.username ? { username: id.username } : {}),
  };
  return Object.keys(identity).length > 0 ? identity : undefined;
}

function toCipherDetail(
  cipher: CipherRecord,
  collectionsById: ReadonlyMap<string, SyncCollection>,
): CipherDetail {
  const hidden = isPasswordHidden(cipher, collectionsById);
  const uris = Array.isArray(cipher.login?.uris)
    ? cipher.login.uris
        .filter(
          (entry): entry is { uri: string; match?: number | null } =>
            typeof entry.uri === "string" && entry.uri.length > 0,
        )
        .map((entry) => ({
          uri: entry.uri,
          ...(entry.match !== undefined ? { match: entry.match } : {}),
        }))
    : [];
  const card = extractCard(cipher);
  const identity = extractIdentity(cipher);
  const passkeys = hidden ? [] : extractPasskeySummaries(cipher);

  return {
    ...toCipherSummary(cipher, collectionsById),
    ...(cipher.login?.username ? { username: cipher.login.username } : {}),
    ...(!hidden && cipher.login?.password ? { password: cipher.login.password } : {}),
    ...(!hidden && cipher.login?.totp ? { totp: cipher.login.totp } : {}),
    ...(hidden ? { passwordHidden: true } : {}),
    ...(cipher.notes ? { notes: cipher.notes } : {}),
    uris,
    ...(passkeys.length > 0 ? { passkeys } : {}),
    ...(card ? { card } : {}),
    ...(identity ? { identity } : {}),
  };
}

function normalizeOptionalText(value: string | undefined): string | null {
  return value !== undefined && value.length > 0 ? value : null;
}

function normalizeTrimmedText(value: string | undefined): string | null {
  if (value === undefined) {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeUris(uris: CipherUri[] | undefined): CipherUriWire[] {
  if (!Array.isArray(uris)) {
    return [];
  }
  const normalized: CipherUriWire[] = [];
  for (const entry of uris) {
    const trimmed = typeof entry.uri === "string" ? entry.uri.trim() : "";
    if (!trimmed) {
      continue;
    }
    normalized.push({
      uri: trimmed,
      match: entry.match ?? null,
    });
  }
  return normalized;
}

export class StandaloneBackend implements VaultBackend {
  readonly mode = "standalone" as const;
  readonly capabilities: BackendCapabilities = { ...STANDALONE_CAPABILITIES };

  private readonly snapshotStore: SnapshotStore;
  private readonly sessionStore: SessionStore;
  private readonly settingsStore: SettingsStore;
  private readonly localStorage?: KeyValueStorage;
  private readonly deviceType: DeviceType;
  private readonly deviceName: string;
  private readonly alarms?: AlarmScheduler;
  private readonly fetchFn?: FetchLike;
  private readonly now: () => number;
  private readonly generateDeviceId: () => string;
  private readonly onLock?: () => void;

  private cache: UnlockedCache | null = null;
  private deviceIdentifier: string | null = null;
  private sessionEpoch = 0;
  private snapshotVersion = 0;
  private snapshotWriteChain: Promise<void> = Promise.resolve();

  constructor(options: StandaloneBackendOptions) {
    this.snapshotStore = options.snapshotStore;
    this.sessionStore = options.sessionStore;
    this.settingsStore = options.settingsStore;
    this.localStorage = options.localStorage;
    this.deviceType = options.deviceType;
    this.deviceName = options.deviceName ?? "GoVault WebExtension";
    this.alarms = options.alarms;
    this.fetchFn = options.fetch;
    this.now = options.now ?? (() => Date.now());
    this.generateDeviceId = options.generateDeviceId ?? (() => crypto.randomUUID());
    this.onLock = options.onLock;
  }

  async getStatus(): Promise<BackendStatus> {
    const { activeAccountKey, accounts } = await this.snapshotStore.listAccounts();
    const activeRecord = activeAccountKey
      ? accounts.find((entry) => entry.key === activeAccountKey)
      : undefined;

    if (!activeRecord) {
      return {
        mode: this.mode,
        state: "signed_out",
        accounts: [],
        unlockMethods: [],
        capabilities: { ...STANDALONE_CAPABILITIES },
      };
    }

    let unlocked = false;
    if (this.cache && this.cache.accountKey === activeRecord.key) {
      unlocked = true;
    } else {
      const session = await this.sessionStore.load();
      if (session) {
        unlocked =
          session.accountKey === activeRecord.key &&
          session.accountId === activeRecord.accountId;
        zeroUnlockedSession(session);
        if (!unlocked) {
          await this.sessionStore.clear();
        }
      }
    }

    const summaries: AccountSummary[] = accounts.map((entry) => ({
      key: entry.key,
      email: entry.email,
      serverUrl: entry.serverUrl,
      serverLabel: entry.serverLabel,
      label: formatAccountLabel(entry.email, entry.serverLabel),
      active: entry.key === activeRecord.key,
    }));

    return {
      mode: this.mode,
      state: unlocked ? "unlocked" : "locked",
      accountLabel: formatAccountLabel(activeRecord.email, activeRecord.serverLabel),
      email: activeRecord.email,
      serverUrl: activeRecord.serverUrl,
      ...(activeRecord.lastSyncAt ? { lastSyncAt: activeRecord.lastSyncAt } : {}),
      activeAccountKey: activeRecord.key,
      accounts: summaries,
      unlockMethods: ["master_password"],
      capabilities: { ...STANDALONE_CAPABILITIES },
    };
  }

  async login(input: LoginInput): Promise<StandaloneLoginResult> {
    const loginEpoch = ++this.sessionEpoch;
    const endpoints = resolveEndpoints(input.server);
    const email = normalizeEmail(input.email);
    if (!email || !input.masterPassword) {
      throw new BackendError("INVALID_INPUT", "Email and master password are required.");
    }

    const deviceIdentifier = await this.getOrCreateDeviceIdentifier();

    const api = this.createApiClient(endpoints, deviceIdentifier);
    const kdf = await api.prelogin(email);
    const masterKey = await deriveMasterKey(input.masterPassword, email, kdf);

    let userKey: SymmetricKey | null = null;
    let orgKeys: Map<string, SymmetricKey> | null = null;
    try {
      const masterPasswordHash = await deriveMasterPasswordHash(masterKey, input.masterPassword);
      const loginResult = await api.loginWithPassword({
        email,
        masterPasswordHash,
        twoFactor: input.twoFactor,
        newDeviceOtp: input.newDeviceOtp,
      });

      if (loginResult.status === "two_factor_required") {
        return {
          status: "two_factor_required",
          challenge: loginResult.challenge,
          message: loginResult.message,
        };
      }

      if (loginResult.status === "new_device_required") {
        return {
          status: "new_device_required",
          message: loginResult.message,
        };
      }

      const token = loginResult.token;
      const protectedKey = extractProtectedKey(token);
      userKey = await decryptUserKey(protectedKey, masterKey);

      const syncPayload = await api.sync(token.access_token);
      const accountKey = makeAccountKey(endpoints.baseUrl, syncPayload.profile.id);
      const { accounts } = await this.snapshotStore.listAccounts();
      const exists = accounts.some((entry) => entry.key === accountKey);
      if (!exists && accounts.length >= MAX_ACCOUNTS) {
        throw new BackendError(
          "ACCOUNT_LIMIT",
          `You can sign in to at most ${MAX_ACCOUNTS} accounts.`,
        );
      }

      orgKeys = await unwrapProfileOrgKeys(syncPayload, userKey);
      const nowIso = new Date(this.now()).toISOString();

      if (loginEpoch !== this.sessionEpoch) {
        throw new BackendError("LOCKED", "Account state changed during sign in.");
      }

      await this.lock();
      const postLockEpoch = this.sessionEpoch;

      const snapshot = await this.snapshotStore.save({
        endpoints,
        email,
        accountId: syncPayload.profile.id,
        deviceIdentifier,
        kdf,
        protectedKey: syncPayload.profile.key ?? protectedKey,
        refreshToken: token.refresh_token ?? null,
        lastSyncAt: nowIso,
        syncPayload,
      });

      if (postLockEpoch !== this.sessionEpoch) {
        throw new BackendError("LOCKED", "Account state changed during sign in.");
      }

      const session: UnlockedSession = {
        accountKey,
        accountId: snapshot.accountId,
        userKey,
        orgKeys,
        accessToken: token.access_token,
      };
      userKey = null;
      orgKeys = null;

      await this.finalizeUnlockedSession(session, snapshot, postLockEpoch);

      return {
        status: "authenticated",
        backendStatus: await this.getStatus(),
      };
    } catch (err) {
      if (userKey) {
        zeroSymmetricKey(userKey);
      }
      if (orgKeys) {
        for (const key of orgKeys.values()) {
          zeroSymmetricKey(key);
        }
        orgKeys.clear();
      }
      throw err;
    } finally {
      zeroBytes(masterKey);
    }
  }

  async sendEmailTwoFactor(input: VerificationChallengeInput): Promise<void> {
    const endpoints = resolveEndpoints(input.server);
    const email = normalizeEmail(input.email);
    const deviceIdentifier = await this.getOrCreateDeviceIdentifier();
    const api = this.createApiClient(endpoints, deviceIdentifier);
    const kdf = await api.prelogin(email);
    const masterKey = await deriveMasterKey(input.masterPassword, email, kdf);
    try {
      const hash = await deriveMasterPasswordHash(masterKey, input.masterPassword);
      await api.sendEmailTwoFactor(email, hash);
    } finally {
      zeroBytes(masterKey);
    }
  }

  async resendNewDeviceOtp(input: VerificationChallengeInput): Promise<void> {
    const endpoints = resolveEndpoints(input.server);
    const email = normalizeEmail(input.email);
    const deviceIdentifier = await this.getOrCreateDeviceIdentifier();
    const api = this.createApiClient(endpoints, deviceIdentifier);
    const kdf = await api.prelogin(email);
    const masterKey = await deriveMasterKey(input.masterPassword, email, kdf);
    try {
      const hash = await deriveMasterPasswordHash(masterKey, input.masterPassword);
      await api.resendNewDeviceOtp(email, hash);
    } finally {
      zeroBytes(masterKey);
    }
  }

  async requestUnlock(input?: { masterPassword?: string }): Promise<BackendStatus> {
    const epoch = this.sessionEpoch;
    const snapshot = await this.snapshotStore.load();
    if (!snapshot) {
      throw new BackendError("SIGNED_OUT", "No account is signed in.");
    }

    const accountKey = makeAccountKey(snapshot.endpoints.baseUrl, snapshot.accountId);

    if (this.cache && this.cache.accountKey === accountKey) {
      return this.getStatus();
    }

    const existingSession = await this.sessionStore.load();
    if (existingSession) {
      if (
        existingSession.accountKey === accountKey &&
        existingSession.accountId === snapshot.accountId
      ) {
        await this.setCache(existingSession, snapshot, epoch);
        return this.getStatus();
      }
      zeroUnlockedSession(existingSession);
      await this.sessionStore.clear();
    }

    const masterPassword = input?.masterPassword;
    if (!masterPassword) {
      throw new BackendError("INVALID_INPUT", "Master password is required to unlock.");
    }

    const masterKey = await deriveMasterKey(masterPassword, snapshot.email, snapshot.kdf);
    let userKey: SymmetricKey | null = null;
    let orgKeys: Map<string, SymmetricKey> | null = null;
    try {
      userKey = await decryptUserKey(snapshot.protectedKey, masterKey);
      orgKeys = await unwrapProfileOrgKeys(snapshot.syncPayload, userKey);

      let accessToken = "";
      let activeSnapshot = snapshot;

      if (snapshot.refreshToken) {
        const api = this.createApiClient(snapshot.endpoints, snapshot.deviceIdentifier);
        try {
          const refreshed = await api.refreshToken(snapshot.refreshToken);
          if (epoch !== this.sessionEpoch) {
            throw new BackendError("LOCKED", "Vault was locked or switched during unlock.");
          }
          accessToken = refreshed.access_token;
          if (refreshed.refresh_token && refreshed.refresh_token !== snapshot.refreshToken) {
            activeSnapshot = await this.snapshotStore.save(
              {
                ...snapshot,
                refreshToken: refreshed.refresh_token,
              },
              { makeActive: false, requireExisting: true },
            );
          }
        } catch (err) {
          if (epoch !== this.sessionEpoch) {
            throw new BackendError("LOCKED", "Vault was locked or switched during unlock.");
          }
          if (!(err instanceof ApiError) || !snapshot.syncPayload) {
            throw err;
          }
          // Offline or expired refresh token: unlock local cached snapshot with empty access token.
          accessToken = "";
        }
      }

      if (epoch !== this.sessionEpoch) {
        throw new BackendError("LOCKED", "Vault was locked or switched during unlock.");
      }

      const session: UnlockedSession = {
        accountKey,
        accountId: activeSnapshot.accountId,
        userKey,
        orgKeys,
        accessToken,
      };
      userKey = null;
      orgKeys = null;

      await this.finalizeUnlockedSession(session, activeSnapshot, epoch);

      return this.getStatus();
    } catch (err) {
      if (userKey) {
        zeroSymmetricKey(userKey);
      }
      if (orgKeys) {
        for (const key of orgKeys.values()) {
          zeroSymmetricKey(key);
        }
        orgKeys.clear();
      }
      throw err;
    } finally {
      zeroBytes(masterKey);
    }
  }

  async sync(): Promise<BackendStatus> {
    const unlocked = await this.ensureUnlocked();
    const epoch = this.sessionEpoch;
    const versionAtSyncStart = this.snapshotVersion;
    const api = this.createApiClient(
      unlocked.snapshot.endpoints,
      unlocked.snapshot.deviceIdentifier,
    );

    let latestSnapshot = unlocked.snapshot;
    let latestAccessToken = unlocked.session.accessToken;

    let syncPayload: RawSyncPayload;
    try {
      const result = await api.executeAuthenticated(
        {
          accessToken: latestAccessToken,
          refreshToken: latestSnapshot.refreshToken,
        },
        (token) => api.sync(token),
        async (refreshed) => {
          this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during sync.");
          latestAccessToken = refreshed.access_token;
          unlocked.session.accessToken = refreshed.access_token;
          await this.sessionStore.save(unlocked.session);
          if (refreshed.refresh_token && refreshed.refresh_token !== latestSnapshot.refreshToken) {
            await this.serializeSnapshotWrite(async () => {
              this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during sync.");
              latestSnapshot = await this.snapshotStore.save(
                {
                  ...unlocked.snapshot,
                  refreshToken: refreshed.refresh_token!,
                },
                { makeActive: false, requireExisting: true },
              );
              this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during sync.");
              unlocked.snapshot = latestSnapshot;
            });
          }
        },
      );
      syncPayload = result.data;
    } catch (err) {
      if (epoch !== this.sessionEpoch) {
        throw new BackendError("LOCKED", "Vault was locked during sync.");
      }
      if (err instanceof ApiError && err.code === "AUTH_EXPIRED") {
        await this.lock();
      }
      throw err;
    }

    this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during sync.");

    const newOrgKeys = await unwrapProfileOrgKeys(syncPayload, unlocked.session.userKey);
    if (this.cache !== unlocked || epoch !== this.sessionEpoch) {
      for (const key of newOrgKeys.values()) {
        zeroSymmetricKey(key);
      }
      throw new BackendError("LOCKED", "Vault was locked during sync.");
    }

    await this.serializeSnapshotWrite(async () => {
      if (this.cache !== unlocked || epoch !== this.sessionEpoch) {
        for (const key of newOrgKeys.values()) {
          zeroSymmetricKey(key);
        }
        throw new BackendError("LOCKED", "Vault was locked during sync.");
      }
      if (this.snapshotVersion !== versionAtSyncStart) {
        for (const key of newOrgKeys.values()) {
          zeroSymmetricKey(key);
        }
        return;
      }

      const updatedSnapshot = await this.snapshotStore.save(
        {
          ...unlocked.snapshot,
          protectedKey: syncPayload.profile.key ?? unlocked.snapshot.protectedKey,
          lastSyncAt: new Date(this.now()).toISOString(),
          syncPayload,
        },
        { makeActive: false, requireExisting: true },
      );

      if (this.cache !== unlocked || epoch !== this.sessionEpoch) {
        for (const key of newOrgKeys.values()) {
          zeroSymmetricKey(key);
        }
        throw new BackendError("LOCKED", "Vault was locked during sync.");
      }

      for (const oldKey of unlocked.session.orgKeys.values()) {
        zeroSymmetricKey(oldKey);
      }
      unlocked.session.orgKeys = newOrgKeys;
      unlocked.session.accessToken = latestAccessToken;

      await this.sessionStore.save(unlocked.session);
      await this.rebuildCipherCache(unlocked.session, updatedSnapshot, epoch);
    });

    return this.getStatus();
  }

  async switchAccount(accountKey: string): Promise<BackendStatus> {
    this.sessionEpoch++;
    const trimmedKey = accountKey.trim();
    if (!trimmedKey) {
      throw new BackendError("INVALID_INPUT", "Account key is required.");
    }

    const { accounts } = await this.snapshotStore.listAccounts();
    if (!accounts.some((entry) => entry.key === trimmedKey)) {
      throw new BackendError("NOT_FOUND", "Account not found.");
    }

    await this.lock();
    await this.snapshotStore.setActiveAccount(trimmedKey);
    return this.getStatus();
  }

  async verifyMasterPassword(password: string): Promise<boolean> {
    const unlocked = await this.ensureUnlocked();
    if (!password) {
      return false;
    }

    const masterKey = await deriveMasterKey(
      password,
      unlocked.snapshot.email,
      unlocked.snapshot.kdf,
    );
    let candidateKey: SymmetricKey | null = null;
    let candidateBytes: Uint8Array | null = null;
    let sessionBytes: Uint8Array | null = null;
    try {
      candidateKey = await decryptUserKey(unlocked.snapshot.protectedKey, masterKey);
      candidateBytes = symmetricKeyToBytes(candidateKey);
      sessionBytes = symmetricKeyToBytes(unlocked.session.userKey);
      return constantTimeEqual(candidateBytes, sessionBytes);
    } catch (err) {
      if (err instanceof CryptoError) {
        return false;
      }
      throw err;
    } finally {
      if (candidateBytes) {
        zeroBytes(candidateBytes);
      }
      if (sessionBytes) {
        zeroBytes(sessionBytes);
      }
      if (candidateKey) {
        zeroSymmetricKey(candidateKey);
      }
      zeroBytes(masterKey);
    }
  }

  async lock(): Promise<void> {
    this.sessionEpoch++;
    this.clearMemoryCache();
    await this.sessionStore.clear();
    if (this.alarms) {
      await clearAutoLock(this.alarms);
    }
    this.onLock?.();
  }

  async logout(accountKey?: string): Promise<BackendStatus> {
    this.sessionEpoch++;
    const { activeAccountKey, accounts } = await this.snapshotStore.listAccounts();

    if (accountKey !== undefined) {
      const trimmedKey = accountKey.trim();
      if (!trimmedKey || !accounts.some((entry) => entry.key === trimmedKey)) {
        throw new BackendError("NOT_FOUND", "Account not found.");
      }
      if (trimmedKey === activeAccountKey) {
        await this.lock();
      } else {
        const session = await this.sessionStore.load();
        if (session) {
          const matchesTarget = session.accountKey === trimmedKey;
          zeroUnlockedSession(session);
          if (matchesTarget) {
            await this.sessionStore.clear();
          }
        }
      }
      await this.snapshotStore.removeAccount(trimmedKey);
      return this.getStatus();
    }

    await this.lock();
    await this.snapshotStore.removeAccount();
    return this.getStatus();
  }

  async getSettings(): Promise<UserSettings> {
    return this.settingsStore.load();
  }

  async updateSettings(patch: Partial<UserSettings>): Promise<UserSettings> {
    const prev = await this.settingsStore.load();
    const updated = await this.settingsStore.update(patch);
    if (updated.autoLockTimeout !== prev.autoLockTimeout && this.alarms) {
      const status = await this.getStatus();
      if (status.state === "unlocked") {
        await scheduleAutoLock(this.alarms, updated.autoLockTimeout);
      }
    }
    return updated;
  }

  async listMatches(url: string): Promise<MatchSummary[]> {
    const unlocked = await this.ensureUnlocked();
    const matchOptions = await this.getMatchOptions(unlocked);
    const matched = filterMatchingCiphers(unlocked.ciphers, url, matchOptions);
    return sortCiphers(matched).map((cipher) => toMatchSummary(cipher, unlocked.collectionsById));
  }

  async evaluateCapturedLogin(
    url: string,
    username: string,
    password: string,
  ): Promise<LoginSaveDecision> {
    if (!this.capabilities.canEditVault || password.length === 0) {
      return { action: "none" };
    }

    let unlocked: UnlockedCache;
    try {
      unlocked = await this.ensureUnlocked();
    } catch (err) {
      if (err instanceof BackendError && (err.code === "SIGNED_OUT" || err.code === "LOCKED")) {
        return { action: "none" };
      }
      throw err;
    }

    const hostname = extractHostname(url);
    if (!hostname) {
      return { action: "none" };
    }
    const defaultName = hostname.replace(/^www\./i, "") || hostname;

    const matchOptions = await this.getMatchOptions(unlocked);
    const matched = sortCiphers(filterMatchingCiphers(unlocked.ciphers, url, matchOptions));
    const eligible = matched.filter((cipher) => {
      if (isPasswordHidden(cipher, unlocked.collectionsById)) {
        return false;
      }
      const raw = this.findRawCipher(unlocked.snapshot, cipher.id);
      return !(raw && isUnsupportedV2Cipher(raw));
    });

    const trimmedUsername = username.trim();
    const lowerUsername = trimmedUsername.toLowerCase();

    if (lowerUsername === "") {
      for (const cipher of eligible) {
        if ((cipher.login?.password ?? "") === password) {
          return { action: "none" };
        }
      }
    }

    let updateTarget: CipherRecord | null = null;
    for (const cipher of eligible) {
      const existingUsername = (cipher.login?.username ?? "").trim().toLowerCase();
      if (existingUsername !== lowerUsername) {
        continue;
      }
      const existingPassword = cipher.login?.password ?? "";
      if (existingPassword === password) {
        return { action: "none" };
      }
      if (!updateTarget) {
        updateTarget = cipher;
      }
    }

    if (updateTarget) {
      if ((updateTarget.reprompt ?? 0) !== 0) {
        return { action: "none" };
      }
      return {
        action: "update",
        cipherId: updateTarget.id,
        host: defaultName,
        itemName: updateTarget.name?.trim() || defaultName,
        username: updateTarget.login?.username?.trim() ?? trimmedUsername,
        password,
      };
    }

    return {
      action: "create",
      host: defaultName,
      itemName: defaultName,
      uri: url,
      username: trimmedUsername,
      password,
    };
  }

  async getLoginSecret(selection: ItemSelection): Promise<LoginSecret> {
    const unlocked = await this.ensureUnlocked();
    const cipher = await this.resolveAuthorizedLoginCipher(unlocked, selection);

    if (isPasswordHidden(cipher, unlocked.collectionsById)) {
      throw new BackendError(
        "PASSWORD_HIDDEN",
        "Password is hidden by collection permissions.",
      );
    }

    return {
      username: cipher.login?.username ?? "",
      password: cipher.login?.password ?? "",
    };
  }

  async getTotp(selection: ItemSelection): Promise<TotpCode> {
    const unlocked = await this.ensureUnlocked();
    const cipher = await this.resolveAuthorizedLoginCipher(unlocked, selection);
    if (isPasswordHidden(cipher, unlocked.collectionsById)) {
      throw new BackendError(
        "PASSWORD_HIDDEN",
        "Password is hidden by collection permissions.",
      );
    }
    const totpSecret = cipher.login?.totp;
    if (!totpSecret) {
      throw new BackendError("NO_TOTP", "Item does not have a TOTP secret.");
    }
    const generated = await generateTotpFromRaw(totpSecret, this.now());
    return {
      code: generated.code,
      expiresAt: generated.expiresAt,
    };
  }

  async search(query: string): Promise<CipherSummary[]> {
    const unlocked = await this.ensureUnlocked();
    const active = unlocked.ciphers.filter(isActiveCipher);
    const trimmed = query.trim().toLowerCase();
    const filtered = trimmed
      ? active.filter((cipher) => cipherMatchesQuery(cipher, trimmed))
      : active;
    return sortCiphers(filtered).map((cipher) => toCipherSummary(cipher, unlocked.collectionsById));
  }

  async getCipher(id: string): Promise<CipherDetail> {
    const unlocked = await this.ensureUnlocked();
    const cipher = unlocked.ciphersById.get(id);
    if (!cipher || !isActiveCipher(cipher)) {
      throw new BackendError("NOT_FOUND", "Item not found.");
    }
    return toCipherDetail(cipher, unlocked.collectionsById);
  }

  async getCipherTotp(id: string): Promise<TotpCode> {
    const unlocked = await this.ensureUnlocked();
    const cipher = unlocked.ciphersById.get(id);
    if (!cipher || !isActiveCipher(cipher)) {
      throw new BackendError("NOT_FOUND", "Item not found.");
    }
    if (isPasswordHidden(cipher, unlocked.collectionsById)) {
      throw new BackendError(
        "PASSWORD_HIDDEN",
        "Password is hidden by collection permissions.",
      );
    }
    const totpSecret = cipher.login?.totp;
    if (!totpSecret) {
      throw new BackendError("NO_TOTP", "Item does not have a TOTP secret.");
    }
    const generated = await generateTotpFromRaw(totpSecret, this.now());
    return {
      code: generated.code,
      expiresAt: generated.expiresAt,
    };
  }

  async createLogin(input: CreateLoginInput): Promise<CipherDetail> {
    const name = input.name.trim();
    if (!name) {
      throw new BackendError("INVALID_INPUT", "Item name is required.");
    }

    const unlocked = await this.ensureUnlocked();
    const epoch = this.sessionEpoch;
    const plainCipher: CipherRecord = {
      id: "",
      type: CipherType.Login,
      folderId: input.folderId ?? null,
      organizationId: null,
      favorite: Boolean(input.favorite),
      reprompt: 0,
      encryptedFor: unlocked.snapshot.accountId,
      name,
      notes: normalizeOptionalText(input.notes),
      archivedDate: null,
      login: {
        username: normalizeTrimmedText(input.username),
        password: normalizeOptionalText(input.password),
        totp: normalizeTrimmedText(input.totp),
        uris: normalizeUris(input.uris),
      },
    };

    const encrypted = await encryptCipher(plainCipher, unlocked.session.userKey);
    const { id: _unusedId, ...payload } = encrypted;

    const created = await this.runAuthenticated(unlocked, epoch, (api, token) =>
      api.createCipher(token, payload),
    );

    const decrypted = await decryptCipher(
      created,
      unlocked.session.userKey,
      unlocked.session.orgKeys,
    );
    this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during save.");

    await this.upsertCipherInSnapshotAndCache(unlocked, epoch, created, decrypted);
    return toCipherDetail(decrypted, unlocked.collectionsById);
  }

  async updateLogin(input: UpdateLoginInput): Promise<CipherDetail> {
    const id = input.id.trim();
    const name = input.name.trim();
    if (!id || !name) {
      throw new BackendError("INVALID_INPUT", "Item id and name are required.");
    }

    const unlocked = await this.ensureUnlocked();
    const epoch = this.sessionEpoch;
    const existingRaw = this.findRawCipher(unlocked.snapshot, id);
    if (!existingRaw || existingRaw.deletedDate != null) {
      throw new BackendError("NOT_FOUND", "Item not found.");
    }
    if (isUnsupportedV2Cipher(existingRaw)) {
      throw new BackendError(
        "UNSUPPORTED_CIPHER",
        "This item uses an unsupported v2 format and cannot be edited.",
      );
    }
    if (existingRaw.type !== CipherType.Login) {
      throw new BackendError("UNSUPPORTED_CIPHER", "Only login items can be edited.");
    }
    if (isPasswordHidden(existingRaw, unlocked.collectionsById)) {
      throw new BackendError(
        "PASSWORD_HIDDEN",
        "Password is hidden by collection permissions.",
      );
    }

    let existingDecrypted: CipherRecord;
    try {
      existingDecrypted = await decryptCipher(
        existingRaw,
        unlocked.session.userKey,
        unlocked.session.orgKeys,
      );
    } catch (err) {
      if (err instanceof CryptoError && err.code === "MISSING_ORG_KEY") {
        throw new BackendError(
          "UNSUPPORTED_CIPHER",
          "Organization key is unavailable for this item.",
        );
      }
      throw err;
    }

    const oldPassword = existingDecrypted.login?.password ?? "";
    const nextPassword =
      input.password !== undefined
        ? normalizeOptionalText(input.password)
        : existingDecrypted.login?.password ?? null;
    const passwordChanged =
      input.password !== undefined &&
      oldPassword.length > 0 &&
      (nextPassword ?? "") !== oldPassword;
    const nowIso = passwordChanged ? new Date(this.now()).toISOString() : undefined;
    const nextPasswordHistory = passwordChanged
      ? [
          { password: oldPassword, lastUsedDate: nowIso! },
          ...(Array.isArray(existingDecrypted.passwordHistory)
            ? existingDecrypted.passwordHistory
            : []),
        ].slice(0, 5)
      : existingDecrypted.passwordHistory;

    const merged: CipherRecord = {
      ...existingDecrypted,
      name,
      ...(input.notes !== undefined ? { notes: normalizeOptionalText(input.notes) } : {}),
      ...(input.folderId !== undefined ? { folderId: input.folderId } : {}),
      ...(input.favorite !== undefined ? { favorite: input.favorite } : {}),
      ...(passwordChanged ? { passwordHistory: nextPasswordHistory } : {}),
      encryptedFor: unlocked.snapshot.accountId,
      archivedDate: existingDecrypted.archivedDate ?? null,
      ...(existingRaw.revisionDate ? { lastKnownRevisionDate: existingRaw.revisionDate } : {}),
      login: {
        ...(existingDecrypted.login ?? {}),
        ...(input.username !== undefined
          ? { username: normalizeTrimmedText(input.username) }
          : {}),
        ...(input.password !== undefined ? { password: nextPassword } : {}),
        ...(passwordChanged ? { passwordRevisionDate: nowIso } : {}),
        ...(input.totp !== undefined ? { totp: normalizeTrimmedText(input.totp) } : {}),
        ...(input.uris !== undefined ? { uris: normalizeUris(input.uris) } : {}),
      },
    };

    const encrypted = await encryptCipher(
      merged,
      unlocked.session.userKey,
      unlocked.session.orgKeys,
    );
    // Strip server-generated legacy `data` JSON so Bitwarden Cloud does not overwrite updated v1 fields.
    const { id: _cipherId, attachments: _attachments, data: _legacyData, ...payload } = encrypted;

    const serverUpdated = await this.runAuthenticated(unlocked, epoch, (api, token) =>
      api.updateCipher(token, id, payload),
    );
    const updated: CipherRecord =
      (!Array.isArray(serverUpdated.collectionIds) || serverUpdated.collectionIds.length === 0) &&
      Array.isArray(existingRaw.collectionIds) &&
      existingRaw.collectionIds.length > 0
        ? { ...serverUpdated, collectionIds: existingRaw.collectionIds }
        : serverUpdated;

    const decrypted = await decryptCipher(
      updated,
      unlocked.session.userKey,
      unlocked.session.orgKeys,
    );
    this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during save.");

    await this.upsertCipherInSnapshotAndCache(unlocked, epoch, updated, decrypted);
    return toCipherDetail(decrypted, unlocked.collectionsById);
  }

  async deleteCipher(id: string): Promise<void> {
    const trimmedId = id.trim();
    if (!trimmedId) {
      throw new BackendError("INVALID_INPUT", "Item id is required.");
    }

    const unlocked = await this.ensureUnlocked();
    const epoch = this.sessionEpoch;
    const existingRaw = this.findRawCipher(unlocked.snapshot, trimmedId);
    if (!existingRaw || existingRaw.deletedDate != null) {
      throw new BackendError("NOT_FOUND", "Item not found.");
    }

    await this.runAuthenticated(unlocked, epoch, (api, token) =>
      api.softDeleteCipher(token, trimmedId),
    );
    this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during delete.");

    const deletedDate = new Date(this.now()).toISOString();
    await this.serializeSnapshotWrite(async () => {
      this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during delete.");
      const syncPayload = unlocked.snapshot.syncPayload;
      if (syncPayload) {
        const nextCiphers = (syncPayload.ciphers ?? []).map((entry) =>
          entry.id === trimmedId ? { ...entry, deletedDate } : entry,
        );
        const updatedSnapshot = await this.snapshotStore.save(
          {
            ...unlocked.snapshot,
            syncPayload: {
              ...syncPayload,
              ciphers: nextCiphers,
            },
          },
          { makeActive: false, requireExisting: true },
        );
        this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during delete.");
        unlocked.snapshot = updatedSnapshot;
        this.snapshotVersion++;
      }

      unlocked.ciphersById.delete(trimmedId);
      unlocked.ciphers = unlocked.ciphers.filter((entry) => entry.id !== trimmedId);
    });
  }

  async listPasskeysForRpId(rpId: string): Promise<StoredPasskeyRecord[]> {
    const unlocked = await this.ensureUnlocked();
    const targetRp = rpId.toLowerCase();
    const results: StoredPasskeyRecord[] = [];
    for (const cipher of sortCiphers(unlocked.ciphers)) {
      if (!isActiveCipher(cipher) || cipher.type !== CipherType.Login) {
        continue;
      }
      if (
        isPasswordHidden(cipher, unlocked.collectionsById) ||
        isReadOnlyCipher(cipher, unlocked.collectionsById)
      ) {
        continue;
      }
      const list = cipher.login?.fido2Credentials;
      if (!Array.isArray(list) || list.length === 0) {
        continue;
      }
      for (const cred of list) {
        if (
          !cred ||
          typeof cred.credentialId !== "string" ||
          !cred.credentialId ||
          typeof cred.rpId !== "string" ||
          cred.rpId.toLowerCase() !== targetRp
        ) {
          continue;
        }
        results.push({
          cipherId: cipher.id,
          itemName: cipher.name ?? "",
          reprompt: (cipher.reprompt ?? 0) !== 0,
          credential: cred,
        });
      }
    }
    return results;
  }

  async listPasskeySaveTargets(origin: string): Promise<PasskeyTargetRecord[]> {
    const unlocked = await this.ensureUnlocked();
    const matchOptions = await this.getMatchOptions(unlocked);
    const matched = sortCiphers(filterMatchingCiphers(unlocked.ciphers, origin, matchOptions));
    const targets: PasskeyTargetRecord[] = [];
    for (const cipher of matched) {
      if ((cipher.reprompt ?? 0) !== 0) {
        continue;
      }
      if (
        isReadOnlyCipher(cipher, unlocked.collectionsById) ||
        isPasswordHidden(cipher, unlocked.collectionsById)
      ) {
        continue;
      }
      const raw = this.findRawCipher(unlocked.snapshot, cipher.id);
      if (raw && (raw.edit === false || isUnsupportedV2Cipher(raw))) {
        continue;
      }
      targets.push({
        cipherId: cipher.id,
        revision: cipher.revisionDate ?? "",
        name: cipher.name ?? "",
        username: cipher.login?.username ?? "",
      });
    }
    return targets;
  }

  async savePasskeyCredential(input: SavePasskeyInput): Promise<CipherDetail> {
    const unlocked = await this.ensureUnlocked();
    const epoch = this.sessionEpoch;

    if (input.targetCipherId) {
      const id = input.targetCipherId.trim();
      const existingRaw = this.findRawCipher(unlocked.snapshot, id);
      if (!existingRaw || existingRaw.deletedDate != null) {
        throw new BackendError("NOT_FOUND", "Item not found.");
      }
      if (isUnsupportedV2Cipher(existingRaw)) {
        throw new BackendError(
          "UNSUPPORTED_CIPHER",
          "This item uses an unsupported v2 format and cannot be edited.",
        );
      }
      if (existingRaw.type !== CipherType.Login) {
        throw new BackendError("UNSUPPORTED_CIPHER", "Passkeys can only be saved to login items.");
      }
      if (isReadOnlyCipher(existingRaw, unlocked.collectionsById)) {
        throw new BackendError("READ_ONLY", "This item is read-only.");
      }
      if (isPasswordHidden(existingRaw, unlocked.collectionsById)) {
        throw new BackendError(
          "PASSWORD_HIDDEN",
          "Password is hidden by collection permissions.",
        );
      }
      if ((existingRaw.reprompt ?? 0) !== 0) {
        throw new BackendError(
          "REPROMPT_REQUIRED",
          "Master password reprompt is required for this item.",
        );
      }

      const existingDecrypted = await decryptCipher(
        existingRaw,
        unlocked.session.userKey,
        unlocked.session.orgKeys,
      );
      const existingCreds = Array.isArray(existingDecrypted.login?.fido2Credentials)
        ? existingDecrypted.login.fido2Credentials
        : [];
      const merged: CipherRecord = {
        ...existingDecrypted,
        encryptedFor: unlocked.snapshot.accountId,
        archivedDate: existingDecrypted.archivedDate ?? null,
        ...(existingRaw.revisionDate ? { lastKnownRevisionDate: existingRaw.revisionDate } : {}),
        login: {
          ...(existingDecrypted.login ?? {}),
          fido2Credentials: [...existingCreds, input.credential],
        },
      };

      const encrypted = await encryptCipher(
        merged,
        unlocked.session.userKey,
        unlocked.session.orgKeys,
      );
      // Strip server-generated legacy `data` JSON so Bitwarden Cloud does not overwrite updated v1 fields.
      const { id: _cipherId, attachments: _attachments, data: _legacyData, ...payload } = encrypted;
      const serverUpdated = await this.runAuthenticated(unlocked, epoch, (api, token) =>
        api.updateCipher(token, id, payload),
      );
      const updated: CipherRecord =
        (!Array.isArray(serverUpdated.collectionIds) || serverUpdated.collectionIds.length === 0) &&
        Array.isArray(existingRaw.collectionIds) &&
        existingRaw.collectionIds.length > 0
          ? { ...serverUpdated, collectionIds: existingRaw.collectionIds }
          : serverUpdated;
      const decrypted = await decryptCipher(
        updated,
        unlocked.session.userKey,
        unlocked.session.orgKeys,
      );
      this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during save.");
      await this.upsertCipherInSnapshotAndCache(unlocked, epoch, updated, decrypted);
      return toCipherDetail(decrypted, unlocked.collectionsById);
    }

    const name = input.name.trim() || input.credential.rpId || "Passkey";
    const plainCipher: CipherRecord = {
      id: "",
      type: CipherType.Login,
      folderId: null,
      organizationId: null,
      favorite: false,
      reprompt: 0,
      encryptedFor: unlocked.snapshot.accountId,
      name,
      notes: null,
      archivedDate: null,
      login: {
        username: normalizeTrimmedText(input.username),
        password: null,
        totp: null,
        uris: [{ uri: input.origin, match: null }],
        fido2Credentials: [input.credential],
      },
    };

    const encrypted = await encryptCipher(plainCipher, unlocked.session.userKey);
    const { id: _unusedId, ...payload } = encrypted;
    const created = await this.runAuthenticated(unlocked, epoch, (api, token) =>
      api.createCipher(token, payload),
    );
    const decrypted = await decryptCipher(
      created,
      unlocked.session.userKey,
      unlocked.session.orgKeys,
    );
    this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during save.");
    await this.upsertCipherInSnapshotAndCache(unlocked, epoch, created, decrypted);
    return toCipherDetail(decrypted, unlocked.collectionsById);
  }

  async getPasskeyForAssertion(
    cipherId: string,
    credentialId: string,
    rpId: string,
  ): Promise<CipherFido2CredentialWire> {
    const unlocked = await this.ensureUnlocked();
    const cipher = unlocked.ciphersById.get(cipherId);
    if (!cipher || !isActiveCipher(cipher) || cipher.type !== CipherType.Login) {
      throw new BackendError("NOT_FOUND", "Passkey item not found.");
    }
    if (isPasswordHidden(cipher, unlocked.collectionsById)) {
      throw new BackendError(
        "PASSWORD_HIDDEN",
        "Password is hidden by collection permissions.",
      );
    }
    if (isReadOnlyCipher(cipher, unlocked.collectionsById)) {
      throw new BackendError("READ_ONLY", "This item is read-only.");
    }
    if ((cipher.reprompt ?? 0) !== 0) {
      throw new BackendError(
        "REPROMPT_REQUIRED",
        "Master password reprompt is required for this passkey.",
      );
    }
    const targetRp = rpId.toLowerCase();
    const list = cipher.login?.fido2Credentials;
    if (!Array.isArray(list)) {
      throw new BackendError("NOT_FOUND", "Passkey not found.");
    }
    const found = list.find(
      (entry) =>
        entry &&
        entry.credentialId === credentialId &&
        typeof entry.rpId === "string" &&
        entry.rpId.toLowerCase() === targetRp,
    );
    if (!found) {
      throw new BackendError("NOT_FOUND", "Passkey not found.");
    }
    return found;
  }

  private async getOrCreateDeviceIdentifier(): Promise<string> {
    if (this.deviceIdentifier) {
      return this.deviceIdentifier;
    }

    if (this.localStorage) {
      const stored = await this.localStorage.get(DEVICE_ID_STORAGE_KEY);
      const existing = stored[DEVICE_ID_STORAGE_KEY];
      if (typeof existing === "string" && existing.trim().length > 0) {
        this.deviceIdentifier = existing;
        return existing;
      }
    }

    const existingSnapshot = await this.snapshotStore.load();
    const id = existingSnapshot?.deviceIdentifier || this.generateDeviceId();
    this.deviceIdentifier = id;

    if (this.localStorage) {
      await this.localStorage.set({ [DEVICE_ID_STORAGE_KEY]: id });
    }

    return id;
  }

  private createApiClient(
    endpoints: VaultSnapshot["endpoints"],
    deviceIdentifier: string,
  ): ApiClient {
    return new ApiClient({
      endpoints,
      deviceIdentifier,
      deviceName: this.deviceName,
      deviceType: this.deviceType,
      fetch: this.fetchFn,
    });
  }

  private assertActiveUnlocked(unlocked: UnlockedCache, epoch: number, message: string): void {
    if (this.cache !== unlocked || epoch !== this.sessionEpoch) {
      throw new BackendError("LOCKED", message);
    }
  }

  private async ensureUnlocked(): Promise<UnlockedCache> {
    if (this.cache) {
      return this.cache;
    }

    const epoch = this.sessionEpoch;
    const snapshot = await this.snapshotStore.load();
    if (!snapshot) {
      throw new BackendError("SIGNED_OUT", "No account is signed in.");
    }

    const accountKey = makeAccountKey(snapshot.endpoints.baseUrl, snapshot.accountId);
    const session = await this.sessionStore.load();
    if (!session) {
      throw new BackendError("LOCKED", "Vault is locked.");
    }
    if (session.accountKey !== accountKey || session.accountId !== snapshot.accountId) {
      zeroUnlockedSession(session);
      await this.sessionStore.clear();
      throw new BackendError("LOCKED", "Vault is locked.");
    }

    await this.setCache(session, snapshot, epoch);
    return this.cache!;
  }

  private async finalizeUnlockedSession(
    session: UnlockedSession,
    snapshot: VaultSnapshot,
    epoch: number,
  ): Promise<void> {
    let sessionSaved = false;
    try {
      await this.setCache(session, snapshot, epoch);
      if (epoch !== this.sessionEpoch) {
        throw new BackendError("LOCKED", "Vault was locked or switched during unlock.");
      }
      await this.sessionStore.save(session);
      sessionSaved = true;
      if (epoch !== this.sessionEpoch) {
        throw new BackendError("LOCKED", "Vault was locked or switched during unlock.");
      }
      await this.applyAutoLockAlarm();
    } catch (err) {
      if (this.cache?.session === session) {
        this.clearMemoryCache();
      } else {
        zeroUnlockedSession(session);
      }
      if (sessionSaved && epoch === this.sessionEpoch) {
        await this.sessionStore.clear().catch(() => {});
        if (this.alarms) {
          await clearAutoLock(this.alarms).catch(() => {});
        }
      }
      throw err;
    }
  }

  private async setCache(
    session: UnlockedSession,
    snapshot: VaultSnapshot,
    expectedEpoch: number,
  ): Promise<void> {
    this.clearMemoryCache();
    await this.rebuildCipherCache(session, snapshot, expectedEpoch);
  }

  private async rebuildCipherCache(
    session: UnlockedSession,
    snapshot: VaultSnapshot,
    expectedEpoch: number,
  ): Promise<void> {
    const rawCiphers = snapshot.syncPayload?.ciphers ?? [];
    const { ciphers } = await decryptCiphers(rawCiphers, session.userKey, session.orgKeys);
    if (expectedEpoch !== this.sessionEpoch) {
      zeroUnlockedSession(session);
      throw new BackendError("LOCKED", "Vault was locked or switched.");
    }

    const ciphersById = new Map<string, CipherRecord>();
    for (const cipher of ciphers) {
      ciphersById.set(cipher.id, cipher);
    }

    const collectionsById = new Map<string, SyncCollection>();
    if (Array.isArray(snapshot.syncPayload?.collections)) {
      for (const collection of snapshot.syncPayload.collections) {
        if (collection && typeof collection.id === "string") {
          collectionsById.set(collection.id, collection);
        }
      }
    }

    const equivalentDomains = buildEquivalentDomainMap(snapshot.syncPayload?.domains);

    if (this.cache && this.cache.session === session) {
      this.cache.snapshot = snapshot;
      this.cache.ciphers = ciphers;
      this.cache.ciphersById = ciphersById;
      this.cache.collectionsById = collectionsById;
      this.cache.equivalentDomains = equivalentDomains;
    } else {
      this.cache = {
        accountKey: makeAccountKey(snapshot.endpoints.baseUrl, snapshot.accountId),
        session,
        snapshot,
        ciphers,
        ciphersById,
        collectionsById,
        equivalentDomains,
      };
    }
  }

  private clearMemoryCache(): void {
    if (this.cache) {
      zeroUnlockedSession(this.cache.session);
      this.cache = null;
    }
  }

  private async applyAutoLockAlarm(): Promise<void> {
    if (!this.alarms) {
      return;
    }
    const settings = await this.settingsStore.load();
    await scheduleAutoLock(this.alarms, settings.autoLockTimeout);
  }

  private async getMatchOptions(unlocked: UnlockedCache): Promise<UriMatchOptions> {
    const settings = await this.settingsStore.load();
    const defaultMatchMode = resolveDefaultUriMatchMode({
      policies: unlocked.snapshot.syncPayload?.policies,
      organizations: unlocked.snapshot.syncPayload?.profile.organizations,
      userDefault: settings.defaultUriMatch,
    });
    return {
      defaultMatchMode,
      equivalentDomains: unlocked.equivalentDomains,
    };
  }

  private findRawCipher(snapshot: VaultSnapshot, id: string): CipherRecord | undefined {
    const list = snapshot.syncPayload?.ciphers;
    if (!Array.isArray(list)) {
      return undefined;
    }
    return list.find((entry) => entry.id === id);
  }

  private async runAuthenticated<T>(
    unlocked: UnlockedCache,
    epoch: number,
    operation: (api: ApiClient, accessToken: string) => Promise<T>,
  ): Promise<T> {
    const api = this.createApiClient(
      unlocked.snapshot.endpoints,
      unlocked.snapshot.deviceIdentifier,
    );

    try {
      const result = await api.executeAuthenticated(
        {
          accessToken: unlocked.session.accessToken,
          refreshToken: unlocked.snapshot.refreshToken,
        },
        (token) => operation(api, token),
        async (refreshed) => {
          this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during request.");
          unlocked.session.accessToken = refreshed.access_token;
          await this.sessionStore.save(unlocked.session);
          if (
            refreshed.refresh_token &&
            refreshed.refresh_token !== unlocked.snapshot.refreshToken
          ) {
            await this.serializeSnapshotWrite(async () => {
              this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during request.");
              const saved = await this.snapshotStore.save(
                {
                  ...unlocked.snapshot,
                  refreshToken: refreshed.refresh_token!,
                },
                { makeActive: false, requireExisting: true },
              );
              this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during request.");
              unlocked.snapshot = saved;
            });
          }
        },
      );
      this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during request.");
      return result.data;
    } catch (err) {
      if (epoch !== this.sessionEpoch) {
        throw new BackendError("LOCKED", "Vault was locked during request.");
      }
      if (err instanceof ApiError && err.code === "AUTH_EXPIRED") {
        await this.lock();
      }
      throw err;
    }
  }

  private serializeSnapshotWrite<T>(task: () => Promise<T>): Promise<T> {
    const run = this.snapshotWriteChain.catch(() => {}).then(task);
    this.snapshotWriteChain = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  private async upsertCipherInSnapshotAndCache(
    unlocked: UnlockedCache,
    epoch: number,
    rawCipher: CipherRecord,
    decryptedCipher: CipherRecord,
  ): Promise<void> {
    await this.serializeSnapshotWrite(async () => {
      this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during save.");
      const syncPayload = unlocked.snapshot.syncPayload;
      if (syncPayload) {
        const existingList = syncPayload.ciphers ?? [];
        const index = existingList.findIndex((entry) => entry.id === rawCipher.id);
        const nextCiphers =
          index >= 0
            ? existingList.map((entry, idx) => (idx === index ? rawCipher : entry))
            : [...existingList, rawCipher];

        const updatedSnapshot = await this.snapshotStore.save(
          {
            ...unlocked.snapshot,
            syncPayload: {
              ...syncPayload,
              ciphers: nextCiphers,
            },
          },
          { makeActive: false, requireExisting: true },
        );
        this.assertActiveUnlocked(unlocked, epoch, "Vault was locked during save.");
        unlocked.snapshot = updatedSnapshot;
        this.snapshotVersion++;
      }

      unlocked.ciphersById.set(decryptedCipher.id, decryptedCipher);
      const cacheIndex = unlocked.ciphers.findIndex((entry) => entry.id === decryptedCipher.id);
      if (cacheIndex >= 0) {
        unlocked.ciphers = unlocked.ciphers.map((entry, idx) =>
          idx === cacheIndex ? decryptedCipher : entry,
        );
      } else {
        unlocked.ciphers = [...unlocked.ciphers, decryptedCipher];
      }
    });
  }

  private async resolveAuthorizedLoginCipher(
    unlocked: UnlockedCache,
    selection: ItemSelection,
  ): Promise<CipherRecord> {
    const cipher = unlocked.ciphersById.get(selection.id);
    if (!cipher || !isFillableLoginCipher(cipher)) {
      throw new BackendError("NOT_FOUND", "Login item not found.");
    }
    if ((cipher.revisionDate ?? "") !== selection.revision) {
      throw new BackendError("REVISION_MISMATCH", "Item revision has changed.");
    }
    const matchOptions = await this.getMatchOptions(unlocked);
    if (!matchesCipher(cipher, selection.url, matchOptions)) {
      throw new BackendError("ORIGIN_MISMATCH", "Item does not match the target URL.");
    }
    return cipher;
  }
}
