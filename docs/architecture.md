# GoVault WebExtension Architecture (Phase 1)

## 1. Goal and Scope

GoVault WebExtension is a clean-room, MIT-licensed browser extension for Chrome and Firefox (Manifest V3). It connects directly to Bitwarden Cloud (US and EU) and self-hosted Vaultwarden in **Standalone mode**, and leaves a clean backend boundary to connect to GoVault Desktop in **Native Bridge mode** later.

Phase 1 delivers a working, secure Standalone extension with login, sync, offline cache, TOTP for all accounts, URI matching, popup vault access, keyboard shortcut autofill, and context-menu autofill. Phase 2 adds inline Shadow DOM overlays, save/update prompts, generator tools, multi-account support, and Native Bridge integration.

### Design Principles

- **Visual consistency**: Match GoVault Desktop's compact, clean Light and Dark visual style, design tokens, typography, and Lucide icons.
- **Lightweight, fast, and battery-friendly**: Keep bundle size and memory use low. Keep the background script strictly event-driven with no idle polling or background loops (use `alarms` and `idle`). Keep content scripts minimal and lazy, without heavy dependencies or continuous full-DOM `MutationObserver` scans. Close temporary Chrome offscreen helpers immediately after use so they draw zero idle power.

---

## 2. Tech Stack and Repository Layout

### Stack

- **Package manager**: `pnpm`
- **Extension framework**: WXT (builds Chrome MV3 and Firefox MV3 from one codebase)
- **UI framework**: Vue 3 with `<script setup lang="ts">` and strict TypeScript
- **UI primitives and styling**: Reka UI (copy-owned components in `src/components/ui/` following the `shadcn-vue` pattern), Tailwind CSS, and `lucide-vue-next`
- **Testing**: Vitest and `@vue/test-utils`

### Separation Rule

All business logic lives in pure TypeScript modules under `src/core/` and `src/autofill/`. These modules must never import Vue, Reka UI, or popup/options UI code. UI entrypoints remain thin views over typed messages to the background script.

### Planned Repository Layout

```text
govault-webext/
  AGENTS.md
  LICENSE                         # MIT
  package.json
  pnpm-lock.yaml
  tsconfig.json
  wxt.config.ts                   # Chrome MV3 + Firefox MV3 manifest and build config
  vitest.config.ts
  docs/
    architecture.md
  entrypoints/
    background.ts                 # Background Service Worker (Chrome) / event script (Firefox)
    content.ts                    # Content script for form discovery and autofill
    popup/                        # Thin Vue 3 popup app
      index.html
      main.ts
      App.vue
    options/                      # Thin Vue 3 settings page
      index.html
      main.ts
      App.vue
  src/
    core/
      backend/
        types.ts                  # VaultBackend interface, capabilities, and DTOs
        standalone.ts             # Phase 1 StandaloneBackend implementation
      crypto/
        kdf.ts                    # PBKDF2-SHA256 (Web Crypto) and Argon2id (WASM)
        symmetric.ts              # HKDF-Expand, AES-256-CBC + HMAC-SHA256, EncString
        rsa.ts                    # RSA-OAEP org key unwrap
        cipher.ts                 # Cipher/Folder decrypt & encrypt with lossless unknown fields
      api/
        endpoints.ts              # US/EU cloud and self-hosted URL resolution
        client.ts                 # Fetch client, client headers, redirect policy, error types
      storage/
        snapshot.ts               # Encrypted vault snapshot and account metadata in storage.local
      session/
        session.ts                # Unlocked keys in storage.session, alarms, and idle lock
      totp/
        totp.ts                   # RFC 6238 and Steam Guard TOTP parser and generator
      uri/
        match.ts                  # Bitwarden-compatible URI match rules and domain exclusions
      messaging/
        protocol.ts               # Typed message unions and sender trust checks
    autofill/
      detect.ts                   # Login form and input field detection/scoring
      fill.ts                     # Credential injection and framework-compatible input events
    components/
      ui/                         # Reka UI + Tailwind primitives (shadcn-vue pattern)
    styles/
      tailwind.css
```

---

## 3. Manifest and Permissions

The extension declares permissions that match official Bitwarden extension capabilities so GoVault can reach full functional parity without disruptive permission migrations later.

### Permissions

| Manifest Key | Value | Purpose |
| --- | --- | --- |
| `host_permissions` | `["http://*/*", "https://*/*"]` | Inline autofill overlays, save/update form detection, and HTTP calls to user-configured self-hosted servers |
| `permissions` | `["storage", "tabs", "activeTab", "contextMenus", "alarms", "clipboardWrite", "idle"]` | Local/session storage, active tab URL checks, right-click fill menu, MV3-safe lock timers, clipboard copy/clear, and screen/inactivity lock |
| `permissions` (Chrome only, Slice 4) | `"offscreen"` | Short-lived offscreen clipboard helper for background TOTP auto-copy and alarm-triggered clipboard clear, because Chrome MV3 Service Workers lack `navigator.clipboard`; closed immediately after each write |
| `optional_permissions` | `["nativeMessaging"]` | Requested only when the user enables Native Bridge mode; Standalone works without desktop setup |

### Commands

- `_execute_action`: open the extension popup (browser default or user shortcut).
- `autofill_login`: fill the top matching login on the active tab.
  - Registered with `description` only (no `suggested_key`) so it never conflicts with official Bitwarden when both extensions are installed; users bind their preferred shortcut in browser extension shortcut settings.

### Browser Targets and Gecko IDs

- **Chrome MV3**: background compiled to a Service Worker (`background.service_worker`).
- **Firefox MV3**: background compiled to an event script (`background.scripts`), with `browser_specific_settings.gecko`:
  - Production ID: `browser@govault.txchen.dev`
  - Development ID: `browser-dev@govault.txchen.dev` (selected automatically in `wxt.config.ts` during dev builds)
  - Minimum Firefox version: `128.0` (ensures MV3, `storage.session`, and `wasm-unsafe-eval` support).

### Content Security Policy (CSP)

Extension pages and background contexts use:

```text
script-src 'self' 'wasm-unsafe-eval'; object-src 'self'
```

`wasm-unsafe-eval` enables bundled Argon2id WebAssembly execution under MV3 without permitting `eval` or remote scripts.

---

## 4. `VaultBackend` Abstraction and Message Contract

### Design Goal

Implement **Standalone mode** first, while ensuring **Native Bridge mode** (`dev.txchen.govault` via `gv`, dev host `dev.txchen.govault.dev`) plugs into the same backend boundary later without refactoring popup views, match lists, or autofill logic.

Native Bridge intentionally limits what Desktop exposes: it returns match summaries, a single selected login secret, or a single TOTP code per verified request, and never sends full ciphers, user keys, or TOTP seeds. `VaultBackend` reflects this boundary directly.

### Core `VaultBackend` Interface

```ts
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

export interface BackendStatus {
  mode: BackendMode;
  state: VaultState;
  accountLabel?: string;
  email?: string;
  serverUrl?: string;
  lastSyncAt?: string;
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
  expiresAt: number; // Exclusive Unix seconds
}

export interface VaultBackend {
  readonly mode: BackendMode;
  readonly capabilities: BackendCapabilities;

  getStatus(): Promise<BackendStatus>;
  requestUnlock(input?: { masterPassword?: string }): Promise<BackendStatus>;
  listMatches(url: string): Promise<MatchSummary[]>;
  getLoginSecret(selection: ItemSelection): Promise<LoginSecret>;
  getTotp(selection: ItemSelection): Promise<TotpCode>;

  // Capability-gated standalone operations (undefined or unsupported in Native Bridge)
  lock?(): Promise<void>;
  sync?(): Promise<BackendStatus>;
  search?(query: string): Promise<CipherSummary[]>;
  getCipher?(id: string): Promise<CipherDetail>;
  getCipherTotp?(id: string): Promise<TotpCode>;
}
```

- In **Standalone mode**, `StandaloneBackend` implements the full interface and owns local auth, decryption, sync, and session state. `getCipherTotp(id)` is gated by `canViewCipherDetail` so search and item-detail views can display live TOTP codes without matching the active tab URL, while `getTotp(selection)` stays strictly origin-checked for tab and autofill flows.
- In **Native Bridge mode** (Phase 2), `NativeBridgeBackend` maps `getStatus`, `requestUnlock`, `listMatches`, `getLoginSecret`, and `getTotp` directly to `status`, `unlock`, `list_matches`, `get_secret`, and `get_totp` over `runtime.connectNative`, using 6-digit visual pairing and mutual HMAC-SHA256 challenge/response on every reconnect. Because `ItemSelection` always carries `{ url, id, revision }`, both backends enforce the same origin and revision checks on every fill.

### Runtime Message Contract and Trust Boundary

The Background Service Worker is the sole owner of `VaultBackend`, keys, and tokens. All other contexts communicate through typed request/response messages in `src/core/messaging/protocol.ts`.

#### 1. Privileged Extension Contexts (Popup and Options -> Background)

- Background checks `sender.id === runtime.id` and rejects messages that carry `sender.tab` (content scripts).
- Messages:
  - `vault/status` -> `BackendStatus`
  - `vault/login` -> `{ status }` or `{ twoFactorRequired }` or `{ newDeviceRequired }`
  - `vault/unlock` -> `BackendStatus`
  - `vault/lock` -> `BackendStatus`
  - `vault/logout` -> `BackendStatus`
  - `vault/sync` -> `BackendStatus`
  - `vault/matches-for-tab` (`{ tabId }`) -> `MatchSummary[]` (background reads `tabs.get(tabId).url`)
  - `vault/search` (`{ query }`) -> `CipherSummary[]`
  - `vault/get-cipher` (`{ id }`) -> `CipherDetail`
  - `vault/get-cipher-totp` (`{ id }`) -> `TotpCode`
  - `vault/get-totp` (`{ selection }`) -> `TotpCode`
  - `vault/fill-tab` (`{ tabId, id, revision }`) -> background resolves the active tab URL, fetches `LoginSecret`, optionally fetches `TotpCode`, and sends a single fill command to the target frame.
  - `settings/get`, `settings/update`

#### 2. Content Script <-> Background (Least Privilege)

Content scripts run inside untrusted web pages and never receive keys, tokens, full cipher lists, or unrequested passwords.

- **Content -> Background**:
  - `content/list-matches`: no URL parameter from the page; background uses `sender.url` (or `sender.tab.url`) from the browser runtime. Returns only `MatchSummary[]` (no passwords or TOTP seeds).
  - `content/fill-item` (`{ id, revision }`): triggered by explicit user interaction. Background re-checks `sender.url` against URI match rules before calling `getLoginSecret({ url, id, revision })` and returning `{ username, password }`.
- **Background -> Content**:
  - `content/apply-fill` (`{ username, password }`): sent after a popup click, the `autofill_login` keyboard shortcut, or context menu selection. Content script fills only visible, matching login fields in the target frame.

---

## 5. Standalone Core Design

### 5.1 Cryptography (`src/core/crypto/`)

All cryptographic rules align with `govault/docs/vaultcore-spec.md`.

- **Email normalization**: `email.trim().toLowerCase()` before every KDF call or `Auth-Email` header.
- **KDF parameter minimums**: reject PBKDF2 `< 5000` iterations; reject Argon2id with `iterations < 2`, `memory < 16` MiB, or `parallelism < 1`.
- **PBKDF2-SHA256**: run via Web Crypto (`crypto.subtle.deriveBits`) for master key derivation and for the 1-iteration server auth hash `Base64(PBKDF2-SHA256(masterKey, password, 1, 32))`.
- **Argon2id WASM**:
  - Use a small, MIT-licensed Argon2id WebAssembly package bundled locally in the extension (such as `hash-wasm`).
  - Salt is `SHA-256(utf8(normalizedEmail))` (32 bytes), not the raw email string.
  - Memory parameter is `kdfMemory * 1024` KiB.
  - Must run inside the MV3 Service Worker under `wasm-unsafe-eval` with no network fetch.
- **HKDF-Expand key stretching (no HKDF-Extract)**:
  - Stretch `masterKey` using RFC 5869 `HKDF-Expand` only (`PRK = masterKey`, `info = "enc"` and `"mac"`, 32 bytes each).
  - Web Crypto's built-in `HKDF` algorithm always runs `HKDF-Extract` first. Implement single-block `HKDF-Expand` directly with Web Crypto `HMAC-SHA256(masterKey, info || 0x01)`.
- **Symmetric encryption (`EncString` Type 2)**:
  - Format: `2.<b64(iv)>|<b64(ct)>|<b64(mac)>`.
  - Use a 16-byte CSPRNG IV (`crypto.getRandomValues`), AES-256-CBC with PKCS#7 padding, and `HMAC-SHA256(macKey, iv || ct)` over raw bytes.
  - Verify the MAC in constant time before calling AES decrypt.
  - Reject Type 0 (`AesCbc256_B64`) on cipher fields. Allow Type 0 only inside `decryptUserKey` using raw `masterKey` for legacy accounts.
- **Per-cipher key (`cipher.key`)**:
  - If `cipher.key` is present, unwrap it with `userKey` (or the cipher's `orgKey`) to obtain the 64-byte `cipherKey` used for all encrypted fields on that cipher. Preserve `cipher.key` when updating.
- **Organization keys (RSA-OAEP)**:
  - Decrypt `profile.privateKey` (Type 2 with `userKey`), import as PKCS#8 `RSA-OAEP` (SHA-1 for Type 4, SHA-256 for Type 3) via Web Crypto, and unwrap each organization key in `profile.organizations`.
- **Unsupported v2 blob ciphers**:
  - Detect sealed `cipher.data` v2 items and skip/report them cleanly rather than corrupting or crashing vault decryption.

### 5.2 Session Lifecycle (`src/core/session/`)

MV3 Service Workers suspend after short idle periods. Storing unlocked keys only in JS memory would force users to re-unlock constantly.

- **Unlocked key storage**:
  - Store the unlocked 64-byte `userKey`, unwrapped `orgKeys`, and active `accessToken` in `chrome.storage.session` (`browser.storage.session` on Firefox).
  - Call `chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })` when available so content scripts cannot access session storage.
  - The browser wipes `storage.session` automatically when the browser exits.
- **Encrypted local cache (`chrome.storage.local`)**:
  - Store only encrypted data and non-secret metadata: schema version, server endpoints, normalized email, account ID, KDF config, server `protectedKey`, `refreshToken`, `lastSyncAt`, and the raw encrypted `/api/sync` payload.
  - Never store the raw master password or decrypted vault items in `storage.local`.
  - Clear `refreshToken` and cached snapshot on logout.
- **Locking and timers**:
  - Use `chrome.alarms` for auto-lock timeouts (default 15 minutes; options: 1m, 5m, 15m, 1h, browser restart, never) because `setTimeout` does not survive Service Worker suspension.
  - Listen to `chrome.idle.onStateChanged` to lock when the OS locks (`"locked"`) or goes idle when configured.
  - On lock, delete all key material and access tokens from `storage.session`, clear decrypted in-memory caches, reset the toolbar badge, and broadcast a status change to open extension views.

### 5.3 Auth, API Client, and Sync (`src/core/api/`, `src/core/storage/`)

- **Server endpoints**:
  - Bitwarden Cloud US: `https://api.bitwarden.com`, `https://identity.bitwarden.com`, `https://vault.bitwarden.com`.
  - Bitwarden Cloud EU: `https://api.bitwarden.eu`, `https://identity.bitwarden.eu`, `https://vault.bitwarden.eu`.
  - Self-hosted (Vaultwarden): `<base>/api` and `<base>/identity`.
  - Refuse all redirects on API and identity requests with `redirect: "manual"`. In browsers, manual redirects return `response.type === "opaqueredirect"` (`status === 0`, empty headers), so `Location` cannot be inspected; reject `response.type === "opaqueredirect"` (and `3xx` responses in non-browser mocks) with a clear error telling the user to configure the final server URL.
- **Client headers and WAF compatibility**:
  - Send `Bitwarden-Client-Name`, `Bitwarden-Client-Version` (`2026.11.0`, matching GoVault), and `Device-Type` (`2` for Chrome extension, `3` for Firefox extension) on API calls.
  - On `POST /identity/accounts/prelogin`, account for Bitwarden Cloud WAF behavior observed in GoVault: if standard browser headers trigger a fallback KDF on Bitwarden Cloud, use `Bitwarden-Client-Name: cli` for prelogin only while keeping `client_id=browser`, `Bitwarden-Client-Name: browser`, and the browser `Device-Type` on token and API requests. Validate against live Bitwarden Cloud during Slice 2.
- **Login flows**:
  1. `POST /identity/accounts/prelogin` with `{"email": normalizedEmail}` to obtain KDF parameters.
  2. Derive `masterKey` and `masterPasswordHash`.
  3. `POST /identity/connect/token` (`grant_type=password`, `scope=api offline_access`, `client_id=browser`, `deviceIdentifier` UUIDv4, `deviceName`, `deviceType`, header `Auth-Email: base64url(normalizedEmail)`).
  4. Support **2FA** (`TwoFactorProviders`: Authenticator TOTP `0` and Email `1` in Phase 1; remember-device flag supported) and **new-device verification** (`error: "device_error"` with `"new device verification required"` -> prompt for emailed OTP and retry with `newDeviceOtp`).
- **Token refresh**:
  - On HTTP `401`, refresh once with `grant_type=refresh_token`. If refresh fails, lock the vault and prompt re-authentication.
- **Sync and offline cache**:
  - Use `GET /api/accounts/revision-date` for lightweight freshness checks.
  - Use `GET /api/sync` (including `domains` for equivalent-domain matching) for full sync and save the raw encrypted JSON response atomically to `storage.local`.
  - Preserve unknown fields and all cipher types (`1`–`8`) losslessly.
  - When offline, unlock and decrypt directly from the cached snapshot in `storage.local`.

### 5.4 TOTP and URI Matching (`src/core/totp/`, `src/core/uri/`)

#### TOTP for All Accounts

- Generate TOTP codes locally for **every** account that has a `login.totp` secret, including free `bitwarden.com` accounts. Never gate TOTP behind `profile.premium`.
- Parse `otpauth://totp/...`, `steam://...` (5-character Steam Guard alphabet), and bare Base32 secrets (case-insensitive, spaces and missing `=` padding tolerated).
- Support `SHA1` (default), `SHA256`, and `SHA512`, 6 or 8 digits, and custom periods (default 30s) using Web Crypto `HMAC`.
- Provide one-click copy in the popup, live countdown display, and an optional "Copy TOTP automatically after autofill" setting with clipboard auto-clear.
- **Background clipboard handling (Slice 4)**: Chrome MV3 Service Workers lack `navigator.clipboard`. For background TOTP auto-copy (shortcut or context-menu autofill) and alarm-triggered clipboard auto-clear, Chrome uses a short-lived offscreen document (via the Chrome-only `"offscreen"` permission) that closes immediately after writing so it uses zero idle power. Firefox writes directly through its event-page `navigator.clipboard`.

#### URI Matching

Align URI matching with `govault/internal/vaultcore/uri` and Bitwarden match rules:

- **Input filtering**: ignore trashed (`deletedDate != null`) and archived (`archivedDate != null`) ciphers, non-login ciphers, and non-fillable schemes (`data:`, `about:`, `file:`, `chrome:`, `moz-extension:`).
- **Match modes**:
  - `0` **Base domain** (default): compare registrable domain (eTLD+1 via bundled Public Suffix List, e.g. `tldts-experimental`), normalized to lowercase ASCII (IDNA/Punycode). `localhost` and IP addresses match as themselves. Exclude multi-tenant hosts such as `script.google.com` from `google.com`. Also match equivalent domains from sync `domains` when present.
  - `1` **Host**: match lowercase hostname plus non-default port (`80` omitted for `http`, `443` omitted for `https`).
  - `2` **Starts with**: case-sensitive prefix match on the target URL.
  - `3` **Exact**: exact string match on the target URL.
  - `4` **Regular expression**: case-insensitive regex match; invalid patterns fail closed (`false`).
  - `5` **Never**: never match for autofill.
- **Precedence**: per-URI `match` override -> organization policy `uriMatchDetection` (policy type `16`) when active -> user default match mode -> Base domain (`0`).

---

## 6. Phased Implementation Plan and Acceptance Criteria

### Stage 2: Project Scaffold (Next)

**Scope**
- Initialize `pnpm` project with WXT, Vue 3, strict TypeScript, Tailwind CSS, Reka UI (`shadcn-vue` base components), `lucide-vue-next`, Vitest, and `@vue/test-utils`.
- Configure `wxt.config.ts` with Chrome MV3 and Firefox MV3 targets, Gecko production/dev IDs, manifest permissions, `optional_permissions: ["nativeMessaging"]`, keyboard commands, and `wasm-unsafe-eval` CSP.
- Add MIT `LICENSE` and `.gitignore`.
- Create minimal entrypoints (`background.ts`, `content.ts`, `popup/`, `options/`) and a fast Vitest smoke test.

**Acceptance Criteria**
- [ ] `pnpm typecheck` passes with zero errors.
- [ ] `pnpm test` passes cleanly.
- [ ] `pnpm build` produces a valid Chrome MV3 bundle with expected manifest permissions, commands, and CSP.
- [ ] `pnpm build:firefox` produces a valid Firefox MV3 bundle with `browser@govault.txchen.dev` (and `dev:firefox` uses `browser-dev@govault.txchen.dev`).

---

### Phase 1 — Slice 1: Crypto, KDF, and TOTP Core

**Scope**
- Implement `src/core/crypto/` (PBKDF2, Argon2id WASM, HKDF-Expand, Type 2 symmetric encrypt/decrypt, legacy Type 0 user key unwrap, RSA-OAEP org key unwrap, cipher/folder decryption with per-cipher `key` and lossless field preservation).
- Implement `src/core/totp/` (RFC 6238 and Steam Guard).

**Acceptance Criteria**
- [ ] All verified test vectors from `govault/docs/vaultcore-spec.md` (Vectors 1–9, including MAC tamper negatives and legacy Type 0 unwrap) pass under `pnpm test`.
- [ ] RSA-OAEP org key unwrap and per-cipher `cipher.key` decryption pass unit tests.
- [ ] `src/core/crypto/` and `src/core/totp/` contain zero Vue or DOM imports.

---

### Phase 1 — Slice 2: API Client, Auth, Sync, and Offline Cache

**Scope**
- Implement `src/core/api/` (US/EU cloud + self-hosted endpoints, client headers, prelogin, password grant, 2FA TOTP/Email, new-device OTP, refresh token, revision date, full sync, manual-redirect refusal).
- Implement `src/core/storage/` (versioned encrypted snapshot and account state in `storage.local`).

**Acceptance Criteria**
- [ ] Unit tests with mocked `fetch` cover prelogin, password login, 2FA, new-device OTP, single-retry 401 refresh, and redirect rejection (`opaqueredirect` and `3xx`).
- [ ] Snapshot round-trip tests confirm zero plaintext fields in `storage.local` and lossless preservation of unknown cipher fields.
- [ ] Manual check confirms prelogin and login succeed against Bitwarden Cloud and local Vaultwarden.

---

### Phase 1 — Slice 3: Session Lifecycle, URI Matching, and `StandaloneBackend`

**Scope**
- Implement `src/core/session/` (`storage.session` key persistence, `alarms` auto-lock, `idle` lock).
- Implement `src/core/uri/` (all 6 match modes, IDN/localhost/IP, exclusions, equivalent domains, org policy default).
- Implement `src/core/backend/standalone.ts` and the background message router in `entrypoints/background.ts`.

**Acceptance Criteria**
- [ ] Session survives simulated Service Worker restart via `storage.session` and clears all keys on lock, idle, alarm, or logout.
- [ ] URI matching unit tests cover all 6 modes, non-default ports, localhost/IP, `script.google.com` exclusion, equivalent domains, and trashed/archived filtering.
- [ ] Message router rejects privileged popup/options requests from content scripts and derives content-script URLs exclusively from `sender.url` / `sender.tab.url`.

---

### Phase 1 — Slice 4: Popup UI, Basic Autofill, Shortcuts, and Context Menu

**Scope**
- Build thin Vue 3 + Reka UI Popup: server selector (US/EU/Self-hosted), login + 2FA + new-device OTP, unlock screen, current-tab matches, instant search, item detail view, copy username/password/TOTP (with live countdown), manual sync, and lock.
- Build minimal Options page: lock timeout, idle lock toggle, default URI match mode, copy TOTP on autofill toggle, and account sign-out.
- Implement `src/autofill/` and `entrypoints/content.ts`: login form/field scoring, safe value injection with `input`/`change` events, `autofill_login` shortcut fill, right-click context menu fill, and toolbar badge count for current tab matches.

**Acceptance Criteria**
- [ ] Unit tests cover form/field detection and credential injection without requiring a live browser.
- [ ] Manual smoke test passes in Chrome MV3 and Firefox MV3 against Vaultwarden and a free Bitwarden Cloud account (including TOTP generation/copy, user-bound `autofill_login` shortcut autofill, context menu autofill, offline unlock, and auto-lock).
- [ ] `pnpm typecheck`, `pnpm test`, `pnpm build`, and `pnpm build:firefox` all pass.

---

### Phase 2: Parity Features and Native Bridge

- **Inline Shadow DOM autofill overlay**: isolated Vue/CSS dropdown anchored to focused username/password inputs.
- **Save and update prompts**: detect form submission with new or changed credentials and offer one-click save/update.
- **Generator and Vault CRUD**: password/passphrase generator, create/edit/trash items and folders, multi-account switching.
- **Native Bridge mode (`NativeBridgeBackend`)**:
  - Request optional `nativeMessaging` permission on user opt-in.
  - Connect to `dev.txchen.govault` (`dev.txchen.govault.dev` in dev) via `runtime.connectNative`.
  - Implement 6-digit visual pairing and mutual HMAC-SHA256 reconnect authentication matching GoVault Desktop's Browser Bridge v1 protocol.
  - Plug directly into `VaultBackend` with no changes to the autofill engine or match list UI.
