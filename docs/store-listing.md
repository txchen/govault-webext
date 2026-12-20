# GoVault WebExtension Store Listing Copy

This document contains copy-paste text for Chrome Web Store and Firefox Add-ons (AMO) submissions.

---

## Listing Metadata

- **Name:** GoVault
- **Category:** Productivity
- **License:** MITNC-1.0 (clean-room, open-source)
- **Homepage URL:** `https://github.com/txchen/govault-webext`
- **Privacy Policy URL:** `https://github.com/txchen/govault-webext/blob/master/PRIVACY.md`
- **Support URL:** `https://github.com/txchen/govault-webext/issues`

### Short Description (107 / 132 characters)

```text
Fast, open-source password manager with autofill, TOTP, and passkeys for Bitwarden and Vaultwarden servers.
```

### Full Description

```text
GoVault is a fast, lightweight, open-source password manager extension compatible with Bitwarden Cloud (US and EU) and self-hosted Vaultwarden servers.

Use GoVault in Standalone mode directly in your browser, or connect it to GoVault Desktop in Native Bridge mode to unlock with Touch ID or Windows Hello.

Key features:
- Fast and lightweight: ~213 KB zipped with low memory use and an event-driven background script that uses zero idle polling.
- Non-invasive inline autofill: Shadow DOM field dropdowns appear only when you focus a login field, with zero continuous DOM scanning.
- Built-in TOTP codes: Generate 6-digit RFC 6238 and Steam Guard verification codes for all accounts, with optional auto-copy after autofill.
- Passkey support: Create and sign in with FIDO2 / WebAuthn passkeys stored in your vault.
- Save and update prompts: Capture new or updated credentials on form submission and save them straight to your vault.
- Card and identity autofill: Fill payment cards and identity forms from the popup with one click.
- Password and passphrase generator: Create strong random passwords or Diceware-style passphrases on demand.
- Multi-account switching: Sign in to up to five accounts and switch between them from the popup or Settings.
- Master-password reprompt and blocked domains: Protect sensitive items with a master-password check and disable overlays on chosen domains.
- Privacy first: Zero telemetry, zero analytics, zero tracking. All vault encryption runs locally with Web Crypto and bundled Argon2id WebAssembly.

GoVault is an independent, clean-room MITNC-1.0-licensed project. It is not affiliated with or endorsed by Bitwarden, Inc.
```

---

## Chrome Web Store: Single Purpose

```text
GoVault securely manages, encrypts, generates, and autofills user credentials, TOTP verification codes, payment cards, identities, and passkeys on websites for Bitwarden and Vaultwarden compatible servers.
```

---

## Chrome Web Store: Permission Justifications

### `host_permissions` (`http://*/*`, `https://*/*`)

```text
Users store credentials for arbitrary websites and self-hosted vault servers on any HTTP or HTTPS origin. GoVault needs host access to (1) detect login, card, identity, and passkey forms and autofill matching credentials in the active page, and (2) communicate directly with the user's configured vault server (Bitwarden Cloud US/EU or a self-hosted Vaultwarden/Bitwarden-compatible server).
```

### `storage`

```text
Stores the encrypted vault snapshot, account metadata, extension settings, and blocked domain list in chrome.storage.local, and stores unlocked session keys in chrome.storage.session (restricted to trusted extension contexts and cleared on lock or browser exit).
```

### `tabs`

```text
Reads the active tab URL to match vault items for the current site, updates the toolbar badge match count when tabs switch or navigate, and sends user-initiated autofill messages to the active tab.
```

### `activeTab`

```text
Grants temporary access to the active tab when the user clicks the extension icon, uses a keyboard shortcut, or chooses a context menu action to autofill credentials or passkeys on the current page.
```

### `contextMenus`

```text
Adds a GoVault right-click menu on web pages so users can autofill matching logins, copy usernames, passwords, or TOTP codes, and lock the vault.
```

### `alarms`

```text
Schedules event-driven timers for vault auto-lock and automatic clipboard clearing without running idle background loops.
```

### `clipboardWrite`

```text
Copies usernames, passwords, TOTP verification codes, and generated passwords to the clipboard on explicit user action, and clears the clipboard after the configured timeout.
```

### `idle`

```text
Detects when the system locks or becomes idle so GoVault can automatically lock the vault according to the user's security settings.
```

### `offscreen`

```text
Creates a short-lived Chrome offscreen document with reason CLIPBOARD to write or clear clipboard text from the MV3 service worker, then closes the document immediately after each operation.
```

### `optional_permissions: ["nativeMessaging"]`

```text
Requested only when the user explicitly enables Native Bridge mode in Settings to pair with the local GoVault Desktop application over OS native messaging for system biometric unlock (Touch ID / Windows Hello). Not requested in default Standalone mode.
```

### Remote Code

- **Are you using remote code?** **No.**
- **Justification:** All JavaScript, CSS, and WebAssembly (`hash-wasm` Argon2id) assets are bundled inside the extension package at build time. The extension never fetches or executes remote scripts. Content Security Policy is `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`, where `'wasm-unsafe-eval'` is required solely to instantiate the bundled Argon2id WebAssembly module.

---

## Firefox AMO Reviewer Notes

```text
Build environment & reproducible build steps:
- Node.js 22 LTS (tested with npm ci)
- Commands:
    npm ci
    npm run build:firefox
- Built extension output directory:
    .output/firefox-mv3

Notes for reviewers:
1. Bundled WebAssembly (hash-wasm):
   GoVault bundles the MIT-licensed `hash-wasm` package (Argon2id WASM) inside the extension bundle to support Bitwarden/Vaultwarden accounts configured with Argon2id KDF. This is the only reason `content_security_policy.extension_pages` includes `'wasm-unsafe-eval'`. No remote code is loaded or executed.

2. Data collection declaration:
   `browser_specific_settings.gecko.data_collection_permissions.required` is set to `["none"]`. GoVault collects zero telemetry, zero analytics, and zero personal data. Network requests go only to the user's configured Bitwarden/Vaultwarden server (or over optional local native messaging to GoVault Desktop when explicitly enabled by the user).

3. Content scripts:
   - `content-scripts/content.js` runs in the isolated world to provide Shadow DOM inline autofill, save/update prompts, and one-click form filling.
   - `content-scripts/passkey-main.js` (MAIN world) and `content-scripts/passkey-bridge.js` (isolated world) run on `https://*/*` and `http://localhost/*` (`all_frames: false`) to intercept `navigator.credentials.create` / `.get` for vault-backed passkeys when passkeys are enabled in settings.

4. Clean-room MITNC-1.0 implementation:
   All source code is an original, clean-room MITNC-1.0-licensed TypeScript/Vue 3 codebase built with WXT and Vite.
```
