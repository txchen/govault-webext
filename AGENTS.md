# GoVault WebExtension Agent Guide

GoVault WebExtension is a clean-room, MIT-licensed, cross-browser password manager extension compatible with Bitwarden and Vaultwarden.

## Documentation Pointers

- Read `docs/architecture.md` when designing or changing module boundaries, manifest permissions, `VaultBackend`, crypto, auth, sync, session lifecycle, URI matching, autofill, or implementation phases.

## Engineering Rules

### Code Clarity and Simplicity
- Use the simplest design that meets real requirements, the threat model, and supported browsers.
- Justify every added layer, fallback, or check with a concrete, plausible failure. Remove speculative abstractions.
- Keep `src/core/` and `src/autofill/` pure TypeScript with zero Vue imports so UI code stays thin.

### Visual Consistency
- Match GoVault Desktop's compact, clean Light and Dark visual style, design tokens, typography, and Lucide icons.

### Performance and Battery Efficiency
- Keep bundle size and memory use low.
- Keep the background script strictly event-driven; do not run idle polling or background loops (use `alarms` and `idle` instead).
- Keep content scripts minimal and lazy; avoid heavy dependencies and continuous full-DOM `MutationObserver` scans.
- Close temporary Chrome offscreen helpers immediately after use so they draw zero idle power.

### Tests
- Keep tests fast, behavior-focused, and proportional to the change.
- Test each behavior at the lowest reliable layer (pure unit tests first, component tests when UI logic warrants it).
- Omit speculative edge-case matrices, tests that mirror internal implementation, and redundant framework tests.
- Keep end-to-end tests to a small set of critical user journeys.

### Self-Explanatory Code and Comments
- Express intent through clear names, simple control flow, and cohesive functions.
- Omit comments by default.
- Add a brief comment only when essential intent or an external constraint cannot be clear from code; explain why, not what.
- Keep required legal notices and tool directives.

### Language
- Write all documentation, code identifiers, comments, and commit messages in plain English informed by ASD-STE100 principles: common words, short sentences, active voice, and consistent technical terms.

### Clean-Room MIT License
- Never copy GPL v3.0 code from `bitwarden/clients`.
- Never read or touch `bitwarden_license/`.
- Do not use Bitwarden names, trademarks, or logos in UI, assets, or branding. Use GoVault branding only.

### Git Hygiene
- Never run `git commit`, `git push`, publish, or deploy commands without explicit user approval.

## Tech Stack

- Package manager: `pnpm`
- Extension framework: WXT (Chrome MV3 and Firefox MV3)
- UI: Vue 3 (`<script setup lang="ts">`), TypeScript, Reka UI (`shadcn-vue` pattern), Tailwind CSS, `lucide-vue-next`
- Testing: Vitest and `@vue/test-utils`

## Standard Commands

```bash
pnpm install
pnpm dev            # Chrome MV3 development build
pnpm dev:firefox    # Firefox MV3 development build
pnpm typecheck      # TypeScript type check
pnpm test           # Vitest unit and component tests
pnpm build          # Chrome MV3 production build
pnpm build:firefox  # Firefox MV3 production build
```
