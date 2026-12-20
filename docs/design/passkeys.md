# Passkeys (WebAuthn) Design (Phase 3, Slice 1)

## 1. Goal and Scope

Phase 3 Slice 1 adds clean-room, MITNC-1.0-licensed Passkeys (WebAuthn Level 2 and Level 3) support to GoVault WebExtension for Chrome MV3 and Firefox MV3 (128+).

### Goals

- **Full Bitwarden and Vaultwarden wire compatibility**: Read, create, update, and sign with passkeys stored in `cipher.login.fido2Credentials` for **all** accounts in Standalone mode, including free `bitwarden.com` accounts and self-hosted Vaultwarden.
- **Zero external npm dependencies**: Implement WebAuthn cryptography with native Web Crypto (`ECDSA` `P-256` `SHA-256`), write a minimal deterministic CBOR encoder in pure TypeScript, and reuse the existing `tldts-experimental` dependency for public suffix checks.
- **Strict key isolation and user consent**: Keep all private keys inside the Background script. Require an explicit, trusted click (`event.isTrusted === true`) inside a closed Shadow DOM modal before creating or signing any passkey.
- **Graceful native fallback**: Fall back cleanly to the browser or OS authenticator (Touch ID, Windows Hello, YubiKey, or Chrome/Firefox built-in passkeys) whenever GoVault cannot or should not handle a request, or when the user chooses native fallback.
- **Zero idle cost and strict bundle budget**: Run zero DOM scans, zero `MutationObserver` watches, and zero background loops. Keep `passkey-main.js` at or below **4 kB minified** (target 2–3 kB).

### Out of Scope for Slice 1

- Cross-origin iframes (`allFrames: false`; top-level `frameId === 0` only).
- Conditional UI autofill integration (`mediation: "conditional"` falls back immediately to the browser authenticator in Slice 1).
- Native Bridge passkey delegation to GoVault Desktop (Native Bridge mode falls back to the browser authenticator in Slice 1).
- Non-ES256 algorithms (`RS256` / `-257`, `EdDSA` / `-8`) — requests that do not allow `ES256` (`-7`) fall back to the browser authenticator.
- WebAuthn `prf` and `largeBlob` extensions.
- In-page master password prompt for `reprompt: true` items (GoVault never renders master password inputs inside untrusted web pages).

---

## 2. Bitwarden `login.fido2Credentials` Wire Compatibility

### Wire Schema

Each login cipher stores passkeys in `cipher.login.fido2Credentials` (array, `null`, or omitted). Every entry contains 13 defined fields. Twelve fields are `EncString` Type 2 values encrypted under the cipher's resolved symmetric key (`cipher.key` when present, else `orgKey` for organization ciphers, else `userKey`). One field, `creationDate`, is stored in plaintext.

| Field | Encrypted? | Plaintext Format and Semantics |
| --- | --- | --- |
| `credentialId` | Yes (`EncString` Type 2) | UUIDv4 string on creation (for example, `550e8400-e29b-41d4-a716-446655440000`). The binary WebAuthn `rawId` is the 16 raw bytes decoded from the 32 hex characters. On read, also accept base64url/base64 strings for non-UUID imported passkeys. |
| `keyType` | Yes (`EncString` Type 2) | `"public-key"` |
| `keyAlgorithm` | Yes (`EncString` Type 2) | `"ECDSA"` |
| `keyCurve` | Yes (`EncString` Type 2) | `"P-256"` |
| `keyValue` | Yes (`EncString` Type 2) | Unpadded base64url (RFC 4648 §5) of the PKCS#8 DER private key from `crypto.subtle.exportKey("pkcs8", privateKey)`. On read, accept both base64url and standard base64. |
| `rpId` | Yes (`EncString` Type 2) | Lowercase effective Relying Party ID (for example, `"github.com"`). |
| `rpName` | Yes (`EncString` Type 2) | Relying Party display name (nullable). |
| `userHandle` | Yes (`EncString` Type 2) | Standard base64 of `publicKey.user.id` bytes on write for interoperability with Bitwarden clients (nullable). On read, accept both standard base64 and base64url. |
| `userName` | Yes (`EncString` Type 2) | Account name from `publicKey.user.name` (nullable). |
| `userDisplayName` | Yes (`EncString` Type 2) | Display name from `publicKey.user.displayName` (nullable). |
| `counter` | Yes (`EncString` Type 2) | Decimal integer string. Newly created synced passkeys store `"0"`. |
| `discoverable` | Yes (`EncString` Type 2) | `"true"` or `"false"`. Store `"false"` only when `residentKey === "discouraged"` and `requireResidentKey !== true`; otherwise store `"true"`. |
| `creationDate` | **No (plaintext)** | ISO-8601 UTC timestamp string (for example, `"2026-04-01T12:34:56.789Z"`). |

### TypeScript Wire Model and Lossless Cipher Handling (`src/core/crypto/cipher.ts`)

Extend `src/core/crypto/cipher.ts` so `decryptCipher` and `encryptCipher` handle `login.fido2Credentials` without dropping unknown fields:

```ts
export interface CipherFido2CredentialWire {
  credentialId?: string | null;
  keyType?: string | null;
  keyAlgorithm?: string | null;
  keyCurve?: string | null;
  keyValue?: string | null;
  rpId?: string | null;
  rpName?: string | null;
  userHandle?: string | null;
  userName?: string | null;
  userDisplayName?: string | null;
  counter?: string | null;
  discoverable?: string | null;
  creationDate?: string | null;
  [key: string]: unknown;
}
```

- Add `fido2Credentials?: CipherFido2CredentialWire[] | null` to `CipherLoginWire`.
- Define `FIDO2_ENCRYPTED_FIELDS` containing the 12 encrypted field names (all fields above except `creationDate`).
- In `transformCipher`, when `Array.isArray(cipher.login.fido2Credentials)`, map each entry through `transformObjectFields(entry, FIDO2_ENCRYPTED_FIELDS, transform)`.
- Preserve `creationDate`, `null`/`undefined` optional fields, and any unknown properties via object spread (`{ ...entry }`).
- In `StandaloneBackend.updateLogin`, preserve existing `existingDecrypted.login.fido2Credentials` automatically when editing other login fields.
- Never gate passkey creation, storage, or signing on `profile.premium`. Enable passkeys for every Standalone account.
- Respect organization collection access controls: refuse to read `keyValue`, sign assertions, or write passkeys onto any cipher where `isPasswordHidden(...)` is `true` or `cipher.edit === false`.

### Synced Passkey Counter Rule

Per WebAuthn Level 3 (§6.1 and §7.2), cloud-synced passkeys set Backup Eligible (`BE = 1`) and Backup State (`BS = 1`) and keep `signCount = 0` (`counter = "0"`). Incrementing a counter across multiple devices risks rollback errors before vault sync finishes. On assertion:

- If stored `counter` is `"0"`, empty, or missing, emit `signCount = 0` and do not write back to the server.
- If a pre-existing imported credential stores a positive integer `counter > 0`, parse it as an unsigned 32-bit integer and emit that value in `authenticatorData`.

---

## 3. Minimal Pure-TS WebAuthn Crypto and CBOR (`src/core/passkey/`)

All passkey cryptography and protocol validation live in pure TypeScript under `src/core/passkey/` and run **only in Background**. Content scripts never import from `src/core/passkey/`.

### Module Layout

```text
src/core/passkey/
  cbor.ts       # ~1.5 kB: Deterministic CBOR encoder (ints, bytes, text, maps)
  rp-id.ts      # ~1.5 kB: Strict origin, effective domain, and public suffix validation
  crypto.ts     # ~2.5 kB: P-256 keygen/sign, COSE_Key, ASN.1 DER, authData, attestationObject
  types.ts      # ~1.0 kB: Wire-safe serialized WebAuthn request/response DTOs
  service.ts    # ~3.0 kB: Credential matching, exclude/allow rules, create/assert orchestration
```

### 3.1 Deterministic CBOR Encoder (`src/core/passkey/cbor.ts`)

Support only the CBOR types needed for WebAuthn (`COSE_Key` and `attestationObject`):

- **Major type 0** (unsigned integer `0 .. Number.MAX_SAFE_INTEGER`): shortest encoding (`0..23` inline, `0x18` 1B, `0x19` 2B, `0x1a` 4B, `0x1b` 8B big-endian).
- **Major type 1** (negative integer): encode `-1 - value` with major type `1 << 5` (`-1` -> `0x20`, `-2` -> `0x21`, `-3` -> `0x22`, `-7` -> `0x26`).
- **Major type 2** (byte string `Uint8Array`): length header with major type `2 << 5`, followed by raw bytes.
- **Major type 3** (UTF-8 text string): UTF-8 bytes with length header `3 << 5`.
- **Major type 5** (map): encode each `(key, value)` pair, sort entries by encoded key bytes in bytewise lexicographic order (RFC 8949 §4.2.1), and emit header `5 << 5` with entry count.

For both WebAuthn maps below, RFC 8949 §4.2.1 bytewise order matches CTAP2 canonical CBOR order:

- `COSE_Key` integer keys: `1` (`0x01`) < `3` (`0x03`) < `-1` (`0x20`) < `-2` (`0x21`) < `-3` (`0x22`).
- `attestationObject` text keys: `"fmt"` (`0x63...`) < `"attStmt"` (`0x67...`) < `"authData"` (`0x68...`).

### 3.2 Key Generation, Export, and COSE_Key (`src/core/passkey/crypto.ts`)

1. **Generate P-256 key pair**:
   ```ts
   crypto.subtle.generateKey(
     { name: "ECDSA", namedCurve: "P-256" },
     true,
     ["sign", "verify"],
   )
   ```
2. **Export private key for `keyValue`**:
   - Call `crypto.subtle.exportKey("pkcs8", keyPair.privateKey)`.
   - Encode as unpadded base64url.
   - Zero temporary raw key buffers in a `finally` block after encoding.
3. **Export public key**:
   - Call `crypto.subtle.exportKey("spki", keyPair.publicKey)` for `AuthenticatorAttestationResponse.getPublicKey()` (91 bytes for P-256).
   - Call `crypto.subtle.exportKey("jwk", keyPair.publicKey)` to extract `x` and `y` coordinates, decode from base64url, and left-pad each to exactly 32 bytes.
4. **Encode `COSE_Key` (77 bytes)**:
   - CBOR map: `{ 1: 2, 3: -7, -1: 1, -2: xBytes32, -3: yBytes32 }` (`kty=EC2`, `alg=ES256`, `crv=P-256`).

### 3.3 `authenticatorData`, `attestationObject`, and `clientDataJSON`

#### `authenticatorData` Byte Layout

| Offset | Length | Field | Value |
| --- | --- | --- | --- |
| `0` | 32 | `rpIdHash` | `SHA-256(utf8(rpId))` |
| `32` | 1 | `flags` | `create`: `0x59` (`UP=1, UV=0, BE=1, BS=1, AT=1, ED=0`). `get`: `0x19` (`UP=1, UV=0, BE=1, BS=1, AT=0, ED=0`). |
| `33` | 4 | `signCount` | Big-endian `uint32` (`0` for synced passkeys). |
| `37` *(create only)* | 16 | `aaguid` | All-zero 16 bytes (`00000000-0000-0000-0000-000000000000`). Universally accepted with `fmt: "none"` and requires no FIDO MDS entry. |
| `53` *(create only)* | 2 | `credentialIdLength` | Big-endian `uint16` (`16` for UUIDv4 credential ID). |
| `55` *(create only)* | `L` | `credentialId` | Raw credential ID bytes (16 bytes). |
| `55 + L` *(create only)* | 77 | `credentialPublicKey` | Deterministic CBOR `COSE_Key`. |

#### `attestationObject`

Deterministic CBOR map:

```ts
{
  fmt: "none",
  attStmt: {},
  authData: authenticatorData,
}
```

#### `clientDataJSON`

UTF-8 encoded JSON string constructed strictly in Background using the trusted origin from `sender.url`:

```json
{"type":"webauthn.create","challenge":"<base64url(challenge)>","origin":"<origin>","crossOrigin":false}
```

```json
{"type":"webauthn.get","challenge":"<base64url(challenge)>","origin":"<origin>","crossOrigin":false}
```

### 3.4 ECDSA Assertion Signing and IEEE P1363 to ASN.1 DER

1. Decode `keyValue` from base64url (or standard base64) into PKCS#8 DER bytes.
2. Import with `extractable: false` and usage `["sign"]`:
   ```ts
   crypto.subtle.importKey(
     "pkcs8",
     pkcs8Bytes,
     { name: "ECDSA", namedCurve: "P-256" },
     false,
     ["sign"],
   )
   ```
   Zero `pkcs8Bytes` in a `finally` block immediately after `importKey`.
3. Compute `clientDataHash = SHA-256(clientDataJSONBytes)` (32 bytes).
4. Compute `signedInput = concatBytes(authenticatorDataBytes, clientDataHash)`.
5. Sign with `crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signedInput)` to obtain a 64-byte IEEE P1363 signature (`r` in bytes `0..31`, `s` in bytes `32..63`).
6. Convert P1363 (64 bytes) to ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`:
   - Reject if `rawSig.byteLength !== 64` or if `r` or `s` is all zeros.
   - For each 32-byte component (`r` and `s`):
     1. Trim leading `0x00` bytes while at least 1 byte remains.
     2. If the first remaining byte has the high bit set (`(b[0] & 0x80) !== 0`), prepend one `0x00` byte so ASN.1 treats the integer as positive.
     3. Prefix with `[0x02, length]`.
   - Wrap both encoded integers with `[0x30, rDer.length + sDer.length, ...rDer, ...sDer]`. For P-256, total payload length is at most `70` bytes (`<= 127`), so single-byte DER length encoding is exact.

### 3.5 Strict RP ID Validation (`src/core/passkey/rp-id.ts`)

Background derives the caller origin solely from the runtime-provided `sender.url` and never trusts an origin string sent by the page.

Validation rules for `(senderUrl, senderFrameId, requestedRpId?)`:

1. **Top-level frame only**: Reject when `senderFrameId !== 0`.
2. **Secure context origin**:
   - Parse `originUrl = new URL(senderUrl)`.
   - Allow only `originUrl.protocol === "https:"`, or `originUrl.protocol === "http:"` when `originHostname === "localhost"` or `originHostname.endsWith(".localhost")`.
   - Reject IPv4 and IPv6 literals (`isIpAddress(originHostname)` returns `true`). WebAuthn does not permit IP addresses as RP IDs.
3. **RP ID normalization and syntax**:
   - Normalize `originHostname = originUrl.hostname.toLowerCase().replace(/\.$/, "")`.
   - If `requestedRpId` is omitted or empty, set `rpId = originHostname`.
   - Otherwise reject strings containing whitespace, `:`, `/`, `@`, `?`, `#`, or empty labels. Canonicalize via `new URL("https://" + requestedRpId)` (which also handles IDNA punycode) and verify no port, path, query, hash, or credentials were parsed; normalize to lowercase without trailing dot.
4. **Effective domain suffix check**:
   - Require `rpId === originHostname` OR `originHostname.endsWith("." + rpId)`.
   - Reject cross-site RP IDs (for example, `evil.com` requesting `github.com`, or `a.example.com` requesting `b.example.com`).
5. **Public suffix rejection (using `tldts-experimental`)**:
   - Allow `rpId === "localhost"` only when `originHostname === "localhost"` or `originHostname.endsWith(".localhost")`.
   - For all other hostnames, call `parse(rpId, { allowPrivateDomains: true })`:
     - Reject if `parsed.isIp` is `true`.
     - Reject if `parsed.domain === null` or `rpId === parsed.publicSuffix`.
   - This blocks TLDs (`"com"`), multi-label ICANN suffixes (`"co.uk"`), and shared hosting private suffixes (`"github.io"`, `"appspot.com"`, `"herokuapp.com"`), while allowing registrable domains (`"example.co.uk"`, `"foo.github.io"`) and their subdomains (`"app.example.co.uk"`).

---

## 4. MV3 `MAIN` World <-> `ISOLATED` World <-> Background Architecture

### Execution Contexts and Data Flow

```text
Web Page (MAIN world, untrusted)
  └─ entrypoints/passkey-main.content.ts (world: "MAIN", runAt: "document_start", <= 4 kB)
       │  wraps navigator.credentials.create / get (publicKey only)
       │  window.postMessage (same-origin, random nonce, 500ms ack)
       ▼
Extension Content Script (ISOLATED world, untrusted host DOM)
  └─ entrypoints/passkey-bridge.content.ts (world: "ISOLATED", runAt: "document_start")
       │  validates event.source === window && event.origin === window.location.origin
       │  renders lazy closed Shadow DOM modal (popover="manual", isTrusted click gate)
       │  browser.runtime.sendMessage (no private keys, no raw origin trusted)
       ▼
Background Service Worker / Event Script (TRUSTED)
  └─ entrypoints/background.ts + src/core/messaging/protocol.ts + src/core/passkey/
       │  validates sender.id, sender.frameId === 0, sender.url, RP ID, settings, blockedDomains
       │  reads/writes cipher.login.fido2Credentials via StandaloneBackend
       │  generates P-256 keys and signs assertions with Web Crypto
       └─ returns ONLY public WebAuthn response bytes (never private keys)
```

### 4.1 Why Two Dedicated Secure-Context Entrypoints

Register two new WXT content scripts in addition to the existing `entrypoints/content.ts`:

1. **`entrypoints/passkey-main.content.ts`**:
   - `world: "MAIN"`, `runAt: "document_start"`, `allFrames: false`, `noScriptStartedPostMessage: true`.
   - `matches: ["https://*/*", "http://localhost/*", "http://*.localhost/*"]`.
   - Supported natively by Chrome MV3 and Firefox MV3 (`strict_min_version: "128.0"` already configured in `wxt.config.ts`).
2. **`entrypoints/passkey-bridge.content.ts`**:
   - `world: "ISOLATED"`, `runAt: "document_start"`, `allFrames: false`.
   - `matches: ["https://*/*", "http://localhost/*", "http://*.localhost/*"]`.

Running both at `document_start` on secure contexts keeps `entrypoints/content.ts` under its existing 20 kB bundle budget, avoids injecting any passkey code on insecure `http://` pages, and ensures early page-load WebAuthn calls are never missed.

### 4.2 `MAIN` World Wrapper (`entrypoints/passkey-main.content.ts`)

At `document_start`, if `navigator.credentials` exists:

1. Capture original bound functions immediately:
   - `origCreate = navigator.credentials.create.bind(navigator.credentials)`
   - `origGet = navigator.credentials.get.bind(navigator.credentials)`
2. Replace `navigator.credentials.create` and `navigator.credentials.get` with thin async wrappers.
3. **Immediate local pass-through (zero IPC)** when:
   - `options?.publicKey` is missing or not an object (non-WebAuthn calls such as `PasswordCredential` or `FederatedCredential`).
   - `options.mediation === "conditional"` (Conditional UI falls back natively in Slice 1).
   - `options.signal?.aborted` is already `true` (delegate to native so the browser throws its standard `AbortError`).
   - On `create`: `pubKeyCredParams` is a non-empty array with no entry where `type === "public-key"` and `alg === -7`.
   - On `create`: `authenticatorSelection?.authenticatorAttachment === "cross-platform"` (lets hardware-key-only flows go directly to the OS/browser prompt).
4. **Request serialization**:
   - Convert `BufferSource` fields (`challenge`, `user.id`, `excludeCredentials[].id`, `allowCredentials[].id`) to unpadded base64url strings so payloads are small, immutable plain JSON objects.
   - Generate a 128-bit random request `nonce` via `crypto.getRandomValues(new Uint8Array(16))`.
5. **Nonce + Ack Bridge over `window.postMessage`**:
   - Use `window.postMessage` (not `CustomEvent`) because structured cloning works identically across `MAIN` and `ISOLATED` worlds in Chrome and Firefox without Firefox `cloneInto` wrappers.
   - Message envelope:
     ```ts
     {
       __gvPasskey: 1,
       dir: "main->isolated" | "isolated->main",
       kind: "request" | "abort" | "ack" | "fallback" | "result" | "error",
       nonce: string,
       payload?: unknown,
     }
     ```
   - `MAIN` posts `kind: "request"` with target origin `window.location.origin` and starts a **500 ms handshake timer**.
   - `ISOLATED` sends `kind: "ack"` immediately upon receiving a valid request. Receipt of `"ack"` cancels the 500 ms handshake timer so the user has unlimited time to interact with the modal (bounded only by the site's `AbortSignal` or WebAuthn timeout).
   - If the 500 ms timer fires without `"ack"`, `"fallback"`, or `"result"` (for example, extension disabled or reloaded), `MAIN` removes the pending entry and calls `origCreate(options)` / `origGet(options)`.
   - If `ISOLATED` replies `kind: "fallback"`, `MAIN` calls `origCreate(options)` / `origGet(options)`.
   - If `options.signal` aborts while pending, `MAIN` posts `kind: "abort"` with the `nonce` (so `ISOLATED` closes the modal) and rejects with `options.signal.reason ?? new DOMException("The operation was aborted.", "AbortError")`.
   - If `ISOLATED` replies `kind: "error"`, `MAIN` rejects with `new DOMException(message, name)` (for example, `"NotAllowedError"` when the user cancels).
6. **Spec-Compliant `PublicKeyCredential` Reconstruction**:
   - Build the response object using `Object.create(AuthenticatorAttestationResponse.prototype)` (for `create`) or `Object.create(AuthenticatorAssertionResponse.prototype)` (for `get`) and `Object.create(PublicKeyCredential.prototype)`, defining all WebIDL attributes as own properties via `Object.defineProperties`.
   - Provide WebAuthn L2 and L3 methods:
     - On `PublicKeyCredential`: `id`, `rawId`, `type: "public-key"`, `authenticatorAttachment: "platform"`, `response`, `getClientExtensionResults()`, and `toJSON()`.
     - On `AuthenticatorAttestationResponse`: `clientDataJSON`, `attestationObject`, `getTransports()` -> `["internal", "hybrid"]`, `getAuthenticatorData()`, `getPublicKey()`, `getPublicKeyAlgorithm()` -> `-7`.
     - On `AuthenticatorAssertionResponse`: `clientDataJSON`, `authenticatorData`, `signature`, `userHandle` (`ArrayBuffer | null`).

### 4.3 Complete Fallback Matrix

GoVault falls back cleanly to native `origCreate` / `origGet` without showing a modal in all of the following cases:

| Condition | Where Decided | Result |
| --- | --- | --- |
| Non-`publicKey` credential request | `MAIN` | Immediate native pass-through |
| `mediation === "conditional"` | `MAIN` | Immediate native pass-through |
| `create()` without `ES256` (`-7`) in non-empty `pubKeyCredParams` | `MAIN` + Background | Native fallback |
| `create()` with `authenticatorAttachment === "cross-platform"` | `MAIN` | Native fallback |
| `userVerification === "required"` (`create` or `get`) | `MAIN` + Background | Native fallback |
| `extensions.prf` or `extensions.largeBlob` present | `MAIN` | Native fallback |
| Bridge handshake timeout (> 500 ms without `ack`) | `MAIN` | Native fallback |
| `passkeysEnabled === false` | Background | Native fallback |
| Page domain matches `blockedDomains` | Background | Native fallback |
| Vault is `locked` or `signed_out` | Background | Native fallback |
| Backend mode is `native-bridge` | Background | Native fallback |
| `create()`: `excludeCredentials` matches a stored GoVault passkey for `rpId` | Background | Native fallback (allows enrolling another device/key) |
| `get()`: `allowCredentials` is non-empty and matches zero GoVault passkeys for `rpId` | Background | Native fallback |
| `get()`: `allowCredentials` is empty and zero discoverable GoVault passkeys exist for `rpId` | Background | Native fallback |
| User clicks `"Use browser/device passkey"` in GoVault modal | `ISOLATED` modal | Native fallback |

User cancellation via `Escape` or the modal's `"Cancel"` / close button rejects with `DOMException("The operation was aborted by the user.", "NotAllowedError")` instead of triggering a second browser popup.

### 4.4 `ISOLATED` Bridge and Closed Shadow DOM Modal (`src/autofill/passkey-modal.ts`)

Follow the same zero-host-mutation design and GoVault Light/Dark tokens as `src/autofill/save-toast.ts`:

- **Lazy mount**: Mount `<govault-passkey-host>` on `document.documentElement` with `attachShadow({ mode: "closed" })` only while a passkey prompt is active; remove immediately on resolve, fallback, cancel, or abort.
- **Top-layer rendering**: Use `popover="manual"` with `showPopover()` and `position: fixed; z-index: 2147483647` fallback (identical to `save-toast.ts`). Render as a compact top-right anchored card (or centered compact dialog card) with `role="dialog"`, `aria-modal="true"`, GoVault shield/key icon, and `@media (prefers-color-scheme: dark)` tokens.
- **One active prompt per tab**: If a second passkey request arrives while a modal is already open, reply `error` (`InvalidStateError`) to the second request so prompts never stack.
- **Trusted click gate**: Approve/Sign buttons ignore any event where `event.isTrusted !== true`.
- **Safe DOM construction**: Render `rpId`, `rpName`, `userName`, `userDisplayName`, and cipher names strictly through `textContent` (never `innerHTML`).

#### Save Passkey Modal (`create`)

- Header: GoVault shield icon, `"Save passkey?"`, close button (`×`).
- Body:
  - Relying party: `rpName` (primary) and `rpId` (subtitle).
  - Account: `userName` (and `userDisplayName` if different).
  - Target item selector (shown only when editable matching login items exist): select an existing login item to attach the passkey to (defaulting to a matching username if present) or `"Create new login item"`.
  - Inline error area if server save fails (with `"Retry"` enabled so no unsaved passkey is ever returned to the page).
- Actions:
  - Secondary link/button: `"Use browser/device passkey"` (triggers clean native fallback).
  - Secondary button: `"Cancel"` (rejects with `NotAllowedError`).
  - Primary button: `"Save passkey"` (disables while saving to server, shows `"Saving..."`).

#### Choose Passkey Modal (`get`)

- Header: GoVault shield icon, `"Sign in with passkey"`, close button (`×`).
- Subtitle: `rpId`.
- Body: Compact list of matching passkeys (each row shows `userName || itemName`, subtitle `itemName` or `userDisplayName`, and a lock/shield badge if `reprompt: true`).
  - Clicking a non-reprompt row (or clicking the primary `"Continue"` button when one passkey matches) with `event.isTrusted === true` requests Background to sign the assertion.
  - Rows with `reprompt: true` are visibly marked `"Master password required — use browser/device passkey or disable reprompt in GoVault"` and cannot be clicked to sign.
- Actions:
  - Secondary button: `"Use browser/device passkey"` (triggers clean native fallback).
  - Secondary button: `"Cancel"` (rejects with `NotAllowedError`).

### 4.5 Background Messaging Protocol (`src/core/messaging/protocol.ts`)

Add four least-privilege `ContentRequest` messages. Every handler enforces `sender.id === runtimeId`, `sender.frameId === 0`, and strict RP ID validation against `sender.url`:

1. **`content/passkey-prepare-create`** (`{ rpId?, rpName?, userName, userDisplayName?, userHandle, excludeCredentialIds, pubKeyCredParams }`):
   - Checks `passkeysEnabled`, `blockedDomains`, Standalone mode, unlocked state, `ES256` (`-7`) support, RP ID validity, and `excludeCredentials`.
   - Returns `{ action: "fallback" }` when any fallback condition holds.
   - Otherwise returns `{ action: "prompt", rpId, rpName, targets: PasskeySaveTarget[] }` where each target contains only `{ cipherId, revision, name, username }` for editable, non-`hidePasswords`, non-reprompt matching login ciphers.
2. **`content/passkey-create`** (`{ rpId?, rpName?, userName, userDisplayName?, userHandle, challenge, excludeCredentialIds, pubKeyCredParams, discoverable, credProps?, targetCipherId? }`):
   - Re-validates every security check (RP ID against `sender.url`, `passkeysEnabled`, `blockedDomains`, `excludeCredentials`, target cipher permissions and `!reprompt`).
   - Generates the P-256 key pair and UUIDv4 `credentialId` in Background.
   - Saves the encrypted `Fido2Credential` to the target cipher (or creates a new login cipher with `uri: origin`) via `StandaloneBackend` and awaits server persistence **before** returning.
   - Builds `clientDataJSON`, `authenticatorData`, `attestationObject`, and SPKI `publicKey`.
   - Returns ONLY the public `PasskeyCreateResponsePayload` (never `keyValue`).
3. **`content/passkey-prepare-get`** (`{ rpId?, allowCredentialIds }`):
   - Checks `passkeysEnabled`, `blockedDomains`, Standalone mode, unlocked state, and RP ID validity.
   - Finds matching active, non-`hidePasswords` passkeys for `rpId` filtered by `allowCredentialIds` (or `discoverable !== "false"` when `allowCredentialIds` is empty).
   - If zero credentials match, returns `{ action: "fallback" }`.
   - Otherwise returns `{ action: "prompt", rpId, credentials: PasskeyCandidate[] }` where each candidate has `{ cipherId, credentialId, rpId, userName, userDisplayName, itemName, reprompt }` (no private key material).
4. **`content/passkey-assert`** (`{ rpId?, challenge, cipherId, credentialId, allowCredentialIds }`):
   - Re-validates RP ID against `sender.url`, settings, `blockedDomains`, cipher existence, `!isPasswordHidden`, `!reprompt`, and `allowCredentialIds` membership.
   - If `reprompt` is `true`, returns `{ ok: false, error: { code: "REPROMPT_REQUIRED", message: "..." } }`.
   - Imports `keyValue` as non-extractable `CryptoKey`, signs `authenticatorData || SHA-256(clientDataJSON)`, converts IEEE P1363 to ASN.1 DER, and returns ONLY `PasskeyAssertResponsePayload` (`id`, `rawId`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle`).

---

## 5. Settings, Security, and Bundle Budget

### Settings and Options UI

- **`src/core/session/session.ts`**:
  - Add `passkeysEnabled: boolean` to `UserSettings` with default `true` in `DEFAULT_USER_SETTINGS`.
  - Sanitize in `sanitizeSettings` (fallback to `true` when missing or non-boolean).
- **`entrypoints/options/App.vue`**:
  - Add a `"Use GoVault for passkeys"` toggle (`SwitchRoot` + `SwitchThumb`) bound to `settings.passkeysEnabled` with helper text explaining automatic fallback to browser/device passkeys.
- **Read-only vault visibility (optional in Slice 1 or minimal summary)**:
  - Expose `hasPasskey: boolean` on `CipherSummary` and `passkeys?: Array<{ credentialId: string; rpId: string; userName?: string; creationDate?: string }>` on `CipherDetail` (never `keyValue`) so users can confirm saved passkeys in the popup.

### Security Invariants and Threat Mitigations

| Threat | Mitigation |
| --- | --- |
| Malicious page steals private key from JS heap or DOM | Private keys (`keyValue`, `CryptoKey`) never leave Background. `importKey` uses `extractable: false`, and temporary PKCS#8 byte arrays are zeroed immediately. |
| Cross-site RP ID spoofing (phishing site claims `github.com`) | Background validates `rpId` strictly against runtime `sender.url`, rejects non-HTTPS (except `localhost`), rejects IP addresses, enforces effective domain suffix, and rejects public suffixes via `tldts-experimental` (`allowPrivateDomains: true`). |
| Cross-origin iframe spoofing | Both content scripts use `allFrames: false`, Background rejects `sender.frameId !== 0`, and `ISOLATED` checks `event.source === window && event.origin === window.location.origin`. |
| Clickjacking or synthetic DOM clicks by host page | Modal mounts inside a closed Shadow DOM (`mode: "closed"`) in the top layer (`popover="manual"`), and action handlers reject `event.isTrusted !== true`. |
| Bypassing master password reprompt | Background rejects `content/passkey-assert` and `content/passkey-create` targeting any `reprompt: true` cipher with `REPROMPT_REQUIRED`; chooser disables reprompt rows. |
| Hidden organization passwords | Background skips/rejects ciphers where `isPasswordHidden` is `true` so hidden passkey keys cannot be used or overwritten. |
| Unsaved passkey lockout | Background persists the new passkey to the Bitwarden/Vaultwarden server before returning `PublicKeyCredential` to the website. |
| Locked vault disclosure on blocked sites | Background checks `passkeysEnabled` and `blockedDomains` before checking vault state, returning uniform `{ action: "fallback" }`. |

### Performance and Bundle Budget

- **Zero external npm dependencies**: No new packages added to `package.json`.
- **Zero idle cost**:
  - `passkey-main.js` performs one synchronous method wrap at `document_start` and allocates nothing until a site invokes `navigator.credentials.create/get({ publicKey })`.
  - `passkey-bridge.js` registers one `message` listener and mounts zero DOM nodes and zero `MutationObserver`s until a passkey request arrives.
  - Background remains strictly event-driven with zero timers or polling.
- **Bundle size targets (minified)**:
  - `.output/*/content-scripts/passkey-main.js`: **<= 4 kB** (target 2–3 kB).
  - `.output/*/content-scripts/passkey-bridge.js`: **<= 12 kB** (pure TS, zero Vue/Tailwind).
  - `.output/*/content-scripts/content.js`: unchanged (**<= 20 kB**).

---

## 6. Focused Test Plan

Keep tests fast, deterministic, and behavior-focused under Vitest:

1. **CBOR and WebAuthn Crypto (`tests/passkey-crypto.test.ts`)**:
   - Deterministic CBOR encoding for unsigned/negative integers, byte strings, text strings, empty maps, `COSE_Key` canonical key ordering, and `attestationObject`.
   - P-256 key generation -> PKCS#8 base64url export -> re-import -> assertion signing -> ASN.1 DER verification (verify signature via Web Crypto by converting DER back to P1363, plus test high-bit `0x80` leading zero padding and leading `0x00` stripping edge cases).
   - `authenticatorData` byte offsets (`rpIdHash`, flags `0x5d`/`0x1d`, `signCount`, AAGUID, credentialId length, COSE_Key) and `clientDataJSON` structure.
   - Bitwarden `credentialId` UUIDv4 <-> 16-byte conversion and tolerant base64/base64url decoding for `keyValue` and `userHandle`.
2. **RP ID Validation (`tests/passkey-rp-id.test.ts`)**:
   - Accepts exact HTTPS origin, valid registrable parent domain (`login.example.co.uk` -> `example.co.uk`), `http://localhost:3000` -> `localhost`, and `foo.github.io` -> `foo.github.io`.
   - Rejects non-HTTPS non-localhost (`http://example.com`), IP addresses (`127.0.0.1`, `[::1]`), cross-site RP IDs (`evil.com` -> `github.com`), public suffixes (`co.uk`, `com`, `github.io`), non-zero `frameId`, and malformed hostnames.
3. **Cipher Wire Compatibility (`tests/crypto.test.ts`)**:
   - Round-trip `encryptCipher` / `decryptCipher` on `login.fido2Credentials`: verifies the 12 fields encrypt as Type 2 `EncString`, `creationDate` stays plaintext, and unknown fields survive losslessly.
   - Verifies `StandaloneBackend.updateLogin` preserves existing `fido2Credentials`.
4. **Passkey Service and Protocol (`tests/passkey-service.test.ts`)**:
   - Fallback matrix: `passkeysEnabled === false`, `blockedDomains`, locked/signed-out, Native Bridge mode, unsupported `pubKeyCredParams`, `excludeCredentials` hit, `allowCredentials` miss.
   - End-to-end create (new cipher and attach to existing cipher) persists to server before returning attestation; server error returns failure without returning an unsaved credential.
   - End-to-end assert selects matching credential, enforces `reprompt` (`REPROMPT_REQUIRED`) and `hidePasswords`, and never leaks `keyValue`.
5. **Bridge and Modal (`tests/passkey-bridge.test.ts`)**:
   - `MAIN` wrapper passes through non-`publicKey`, `mediation: "conditional"`, and non-ES256 calls without posting messages; falls back on 500 ms handshake timeout and handles `AbortSignal`.
   - `PublicKeyCredential` instance checks (`instanceof`, `getTransports()`, `getPublicKey()`, `getPublicKeyAlgorithm()`, `getClientExtensionResults()`, `toJSON()`).
   - Closed Shadow DOM modal enforces `event.isTrusted === true`, renders via `textContent`, shows `"Use browser/device passkey"` fallback, and cleans up DOM on close.
6. **Settings (`tests/session.test.ts`)**:
   - `passkeysEnabled` defaults to `true`, persists, and sanitizes invalid values.

---

## 7. Implementation Steps and Acceptance Criteria

### Implementation Steps

1. **Wire encryption (`src/core/crypto/cipher.ts`)**:
   - Add `CipherFido2CredentialWire` and encrypt/decrypt the 12 encrypted fields of `login.fido2Credentials` while keeping `creationDate` plaintext and unknown fields lossless.
2. **Core Passkey engine (`src/core/passkey/`)**:
   - Implement `cbor.ts`, `rp-id.ts`, `crypto.ts`, `types.ts`, and `service.ts` with pure TypeScript and Web Crypto.
3. **Settings and Standalone backend integration**:
   - Add `passkeysEnabled` (default `true`) to `src/core/session/session.ts` and toggle in `entrypoints/options/App.vue`.
   - Expose helper methods on `StandaloneBackend` for passkey cipher lookup, create/attach save (awaiting server write), and assertion lookup while respecting `isPasswordHidden`, `edit`, and `reprompt`.
4. **Background protocol (`src/core/messaging/protocol.ts`)**:
   - Add the four `content/passkey-*` handlers enforcing `sender.id`, `frameId === 0`, `sender.url`, RP ID validation, settings, `blockedDomains`, and `reprompt`.
5. **Content scripts and modal (`src/autofill/passkey-modal.ts`, `entrypoints/passkey-main.content.ts`, `entrypoints/passkey-bridge.content.ts`)**:
   - Implement the ultra-light `MAIN` wrapper, the nonce+ack `window.postMessage` bridge, and the lazy closed Shadow DOM chooser/save modal.
6. **Tests and build checks**:
   - Add unit and DOM tests listed in Section 6.
   - Verify `npm run typecheck`, `npm test`, `npm run build`, and `npm run build:firefox`, and check output sizes of `passkey-main.js`, `passkey-bridge.js`, and `content.js` for both Chrome MV3 and Firefox MV3.

### Acceptance Criteria

- [ ] **Bitwarden wire compatibility**: Newly created passkeys encrypt all 12 secret/metadata fields in `cipher.login.fido2Credentials` as Type 2 `EncString`, store `creationDate` in plaintext, encode `keyValue` as PKCS#8 DER base64url, work for free and self-hosted Standalone accounts, and preserve unknown fields losslessly across decrypt/encrypt and login updates.
- [ ] **WebAuthn crypto correctness**: Pure-TS CBOR encoder + Web Crypto P-256 produce valid `COSE_Key`, `authenticatorData`, `attestationObject` (`fmt: "none"`), `clientDataJSON`, SPKI `getPublicKey()`, and ASN.1 DER signatures verified by standard WebAuthn verification tests.
- [ ] **Strict RP ID security**: Background derives origin solely from `sender.url` (`frameId === 0`), accepts HTTPS and `localhost`, and rejects cross-site RP IDs, IP addresses, and public suffixes (both ICANN and private suffixes such as `co.uk` and `github.io`).
- [ ] **Key isolation and user consent**: Private keys never leave Background; every passkey creation and assertion requires an explicit trusted click (`event.isTrusted === true`) inside a closed Shadow DOM `popover="manual"` modal; `reprompt: true` and hidden-password items are never signed silently.
- [ ] **Clean native fallback**: Requests fall back seamlessly to the browser/OS authenticator when `passkeysEnabled === false`, domain is blocked, vault is locked/signed out or in Native Bridge mode, `mediation === "conditional"`, `excludeCredentials` matches, `allowCredentials` has no match, algorithm is non-ES256, handshake times out, or the user clicks `"Use browser/device passkey"`.
- [ ] **Settings toggle**: Options page includes `"Use GoVault for passkeys"` (`passkeysEnabled`, default `true`), and turning it off immediately disables interception.
- [ ] **Zero idle work and bundle budget**: Zero new npm dependencies, zero `MutationObserver` watches, zero idle loops, and built `passkey-main.js` stays **<= 4 kB minified** in both Chrome MV3 and Firefox MV3 builds.
- [ ] **Quality checks**: `npm run typecheck`, `npm test`, `npm run build`, and `npm run build:firefox` all pass cleanly.
