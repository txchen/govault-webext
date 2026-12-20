# GoVault WebExtension

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![declauded](https://raw.githubusercontent.com/delip/declauded/main/declauded.svg)](https://github.com/delip/declauded)

GoVault WebExtension is a clean-room, MITNC-1.0-licensed browser extension for Chrome and Firefox (Manifest V3). It connects directly to Bitwarden Cloud (US and EU) and self-hosted Vaultwarden in **Standalone mode**, or delegates vault access to GoVault Desktop in **Native Bridge mode**.

## Highlights

- **Ultra-lightweight**: ~203 KB zipped (compared to 15–25 MB for the official Bitwarden extension), with fast startup and low memory use.
- **Battery-friendly**: Strictly event-driven background script with zero idle polling. Temporary Chrome offscreen clipboard helpers close immediately after each use.
- **Free TOTP for all accounts**: Generate RFC 6238 and Steam Guard verification codes for any Bitwarden or Vaultwarden account, with optional auto-copy after autofill.
- **Non-invasive inline autofill**: Minimal Shadow DOM field overlays with zero continuous `MutationObserver` scans.
- **Save and update prompts**: Capture new or updated logins on form submission and save them directly to your vault.
- **Card and identity autofill**: Fill payment cards and identity forms from the popup with one click.
- **Multi-account switching**: Sign in to up to five accounts and switch between them from the popup or settings page.
- **Touch ID and Windows Hello**: Pair with GoVault Desktop over Native Messaging to unlock with system biometrics.
- **Master-password reprompt and blocked domains**: Enforce master-password verification on protected items and suppress inline overlays or save prompts on chosen domains.

## Quick Start

Install dependencies with `npm`:

```bash
npm install
```

### Build for Chrome / Chromium

```bash
npm run build
```

Load the unpacked extension in Chrome, Brave, Arc, or Edge:

1. Open `chrome://extensions`.
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select `.output/chrome-mv3`.

### Build for Firefox

```bash
npm run build:firefox
```

Load the temporary extension in Firefox:

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...`.
3. Select `.output/firefox-mv3/manifest.json`.

### Development Mode

```bash
npm run dev            # Chrome MV3 with hot reload
npm run dev:firefox    # Firefox MV3 with hot reload
```

Desktop Native Bridge pairing with unpacked Chromium builds uses `npm run dev` (native host `dev.txchen.govault.dev` and `GOVAULT_DEV_CHROMIUM_EXTENSION_ID`) until a production Chrome Web Store extension ID is registered.

## Packaging for Stores

Build release ZIP archives in `.output/`:

```bash
npm run zip            # Chrome Web Store archive (.output/govault-webext-*-chrome.zip)
npm run zip:firefox    # Firefox AMO archive and source archive (.output/govault-webext-*-firefox.zip, *-sources.zip)
```

## Verification

Run the standard checks from the repository root:

```bash
npm run typecheck      # TypeScript type check
npm test               # Vitest unit and component tests
npm run build          # Chrome MV3 production build
npm run build:firefox  # Firefox MV3 production build
npm run zip            # Chrome MV3 release zip
npm run zip:firefox    # Firefox MV3 release zip + AMO sources zip
```

## Privacy

GoVault collects zero telemetry, analytics, or tracking data. See the [Privacy Policy](PRIVACY.md) for details.

## License and Trademarks

GoVault WebExtension is an independent clean-room implementation released under [MITNC-1.0](LICENSE) (`LicenseRef-MITNC-1.0`). It contains no GPL code and does not use Bitwarden trademarks, names, or logos in its branding or assets.
