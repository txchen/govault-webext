export type BackendMode = "standalone" | "native-bridge";

export type VaultState =
  | "signed_out"
  | "locked"
  | "unlocked"
  | "account_changed"
  | "disconnected";

export type UnlockMethod =
  | "master_password"
  | "app_password"
  | "touch_id"
  | "windows_hello";

export interface BackendCapabilities {
  canSearchAll: boolean;
  canViewCipherDetail: boolean;
  canEditVault: boolean;
  canSync: boolean;
  canLockLocally: boolean;
  canManageAuthLocally: boolean;
}

export const MAX_ACCOUNTS = 5;

export interface AccountSummary {
  key: string;
  email: string;
  serverUrl: string;
  serverLabel: string;
  label: string;
  active: boolean;
}

export interface BackendStatus {
  mode: BackendMode;
  state: VaultState;
  accountLabel?: string;
  email?: string;
  serverUrl?: string;
  lastSyncAt?: string;
  activeAccountKey?: string;
  accounts?: AccountSummary[];
  unlockMethods: UnlockMethod[];
  capabilities: BackendCapabilities;
}

export interface MatchSummary {
  id: string;
  revision: string;
  name: string;
  username: string;
  hasTotp: boolean;
  reprompt: boolean;
}

export interface ItemSelection {
  url: string;
  id: string;
  revision: string;
}

export interface LoginSecret {
  username: string;
  password: string;
}

export interface TotpCode {
  code: string;
  expiresAt: number;
}

export interface CipherPasskeySummary {
  credentialId: string;
  rpId: string;
  userName?: string;
  creationDate?: string;
}

export interface CipherSummary {
  id: string;
  revision: string;
  type: number;
  name: string;
  subtitle: string;
  folderId?: string;
  organizationId?: string;
  favorite: boolean;
  hasTotp: boolean;
  hasPasskey?: boolean;
  reprompt: boolean;
}

export interface CipherUri {
  uri: string;
  match?: number | null;
}

export interface CipherCard {
  cardholderName?: string;
  number?: string;
  brand?: string;
  expMonth?: string;
  expYear?: string;
  code?: string;
}

export interface CipherIdentity {
  firstName?: string;
  middleName?: string;
  lastName?: string;
  email?: string;
  phone?: string;
  address1?: string;
  address2?: string;
  city?: string;
  state?: string;
  postalCode?: string;
  country?: string;
  company?: string;
  username?: string;
}

export interface CipherDetail extends CipherSummary {
  username?: string;
  password?: string;
  totp?: string;
  passwordHidden?: boolean;
  notes?: string;
  uris: CipherUri[];
  passkeys?: CipherPasskeySummary[];
  card?: CipherCard;
  identity?: CipherIdentity;
}

export interface CreateLoginInput {
  name: string;
  username?: string;
  password?: string;
  totp?: string;
  uris?: CipherUri[];
  notes?: string;
  folderId?: string | null;
  favorite?: boolean;
}

export interface UpdateLoginInput {
  id: string;
  name: string;
  username?: string;
  password?: string;
  totp?: string;
  uris?: CipherUri[];
  notes?: string;
  folderId?: string | null;
  favorite?: boolean;
}

export interface VaultBackend {
  readonly mode: BackendMode;
  readonly capabilities: BackendCapabilities;

  getStatus(): Promise<BackendStatus>;
  requestUnlock(input?: { masterPassword?: string }): Promise<BackendStatus>;
  listMatches(url: string): Promise<MatchSummary[]>;
  getLoginSecret(selection: ItemSelection): Promise<LoginSecret>;
  getTotp(selection: ItemSelection): Promise<TotpCode>;

  lock?(): Promise<void>;
  sync?(): Promise<BackendStatus>;
  switchAccount?(accountKey: string): Promise<BackendStatus>;
  search?(query: string): Promise<CipherSummary[]>;
  getCipher?(id: string): Promise<CipherDetail>;
  getCipherTotp?(id: string): Promise<TotpCode>;
  createLogin?(input: CreateLoginInput): Promise<CipherDetail>;
  updateLogin?(input: UpdateLoginInput): Promise<CipherDetail>;
  deleteCipher?(id: string): Promise<void>;
}
