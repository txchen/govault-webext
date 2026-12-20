# GoVault WebExtension Privacy Policy

**Last updated:** December 2026

GoVault WebExtension ("GoVault") is an open-source, MITNC-1.0-licensed password manager extension for Chrome and Firefox. GoVault protects your vault data and does not collect personal information.

## What GoVault Does Not Collect

- **Zero telemetry:** GoVault does not send usage metrics, crash reports, or diagnostics.
- **Zero analytics:** GoVault does not include third-party analytics SDKs or tracking scripts.
- **Zero ads or tracking:** GoVault does not track your browsing history or show ads.
- **Zero data sales or sharing:** GoVault does not sell, rent, or share your data with any third party.

## How Your Data Is Encrypted and Handled

- **Local encryption:** GoVault encrypts and decrypts all vault items locally in your browser using the Web Crypto API and a bundled Argon2id WebAssembly module (`hash-wasm`). Your master password never leaves your device in plain text.
- **Network traffic:** In Standalone mode, GoVault connects only to the server that you configure (Bitwarden Cloud US, Bitwarden Cloud EU, or your self-hosted Bitwarden-compatible or Vaultwarden server). GoVault makes no other network requests.
- **Optional Native Bridge mode:** When you explicitly enable Native Bridge mode and grant the optional `nativeMessaging` permission, GoVault communicates only with your local GoVault Desktop app over the operating system native messaging channel.
- **Session memory (`storage.session`):** Unlocked vault keys and access tokens stay in `browser.storage.session`, restricted to trusted extension contexts. The browser clears this session data when you lock the vault or close the browser.
- **Local storage (`storage.local`):** GoVault stores your encrypted vault cache, server endpoints, extension settings, and blocked domain list in `browser.storage.local` so you can unlock offline and keep your preferences across restarts.
- **Clipboard:** When you copy a password or verification code, GoVault writes it to your clipboard and clears it automatically after your configured timeout (30 seconds by default).

## How to Clear All Local Data

You can remove all data stored by GoVault at any time:

1. Open the GoVault popup or Settings page and sign out of each account (or remove all accounts).
2. Or uninstall GoVault from your browser (`chrome://extensions` in Chrome, `about:addons` in Firefox), which deletes all extension `storage.local` and `storage.session` data.

## Open Source and Verification

GoVault WebExtension is an independent clean-room implementation under [MITNC-1.0](LICENSE) (`LicenseRef-MITNC-1.0`). You can inspect the complete source code at:

- Repository: https://github.com/txchen/govault-webext
- Issues and support: https://github.com/txchen/govault-webext/issues
