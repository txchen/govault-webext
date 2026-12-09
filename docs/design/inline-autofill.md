# Inline Autofill Overlay Design (Phase 2, Slice 1)

## 1. Goal and Scope

Phase 2 Slice 1 adds a lightweight, non-invasive inline autofill overlay to GoVault WebExtension for Chrome MV3 and Firefox MV3 (128+).

### Goals

- **Zero page layout invasion**: Never wrap host `<input>` elements, never change host `<input>` styles or attributes, and never inject global stylesheets into the page.
- **No fighting with browser native autofill**: Coexist cleanly with Chrome and Firefox built-in password and autofill menus without overlap or keyboard conflicts.
- **Zero idle cost on non-login pages**: Do zero DOM scans, zero `MutationObserver` watches, and zero background IPC calls until the user focuses a candidate login input.
- **Strict security boundaries**: Isolate the overlay UI inside a closed Shadow DOM, send only `MatchSummary[]` to the content script, and require a trusted user gesture (`event.isTrusted === true`) before requesting secrets.
- **Tiny bundle size**: Keep `entrypoints/content.ts` and `src/autofill/` pure TypeScript with zero Vue or Tailwind runtime. Keep `content.js` under **20 kB minified** (target 15–18 kB).

### Out of Scope for Slice 1

- Cross-origin iframes (`allFrames: false`; top-level `frameId === 0` only in Slice 1).
- Save or update login prompts on form submission (Slice 2).
- Inline password generator UI (later Phase 2 slice).
- Master password reprompt modal inside web pages (items carry `reprompt: boolean`, handled when the reprompt slice lands).
- Touch-only mobile layout adjustments.

---

## 2. Zero Page Layout Invasion

Official Bitwarden and several legacy extensions draw inline icons by setting `background-image`, `background-position`, and `padding-right` directly on the page's `<input>` element, or by wrapping the input in a container. Those mutations break custom search bars, `content-box` layouts, floating-label CSS selectors (`input + label`), React/Vue hydration checks, and site-provided icons.

GoVault enforces a **strictly zero-mutation host policy**:

1. **Never mutate host inputs or forms**: Do not change `style`, `class`, `autocomplete`, `padding`, `background-image`, or DOM ancestry on any page element.
2. **Never inject host stylesheets**: Put all overlay CSS inside the closed Shadow DOM.
3. **Single lazy closed Shadow DOM host**:
   - Mount one custom element `<govault-autofill-host>` on `document.documentElement` only when the overlay actually needs to render.
   - Mounting on `document.documentElement` avoids `document.body` transforms, filters, `overflow: hidden`, and SPA body replacements.
   - Use a hyphenated custom tag name (no `customElements.define` needed) so generic page rules such as `html > div` never match the host.
   - Apply an inline host reset: `all: initial !important; position: fixed !important; top: 0 !important; left: 0 !important; width: 0 !important; height: 0 !important; overflow: visible !important; pointer-events: none !important; z-index: 2147483647 !important;`.
   - Call `host.attachShadow({ mode: "closed" })` so host page scripts cannot access `shadowRoot`.
   - Inside the Shadow DOM stylesheet, reset inherited page styles (`:host { all: initial; }`) and define all typography, colors, and `color-scheme: light dark` locally.
4. **Top-layer rendering with HTML Popover API (`popover="manual"`)**:
   - Render two independent elements inside the closed Shadow DOM, each with `popover="manual"`:
     - The **inline trigger button** (`button.gv-trigger`).
     - The **dropdown menu surface** (`div.gv-menu`).
   - Calling `el.showPopover()` promotes each element into the browser's **top layer** (supported in Chrome 114+ and Firefox 125+; GoVault targets Firefox 128+). Top-layer elements paint above page `<dialog>` modals, sticky headers, and `z-index: 2147483647` layers, and ignore ancestor `overflow: hidden`, `transform`, `filter`, and `contain`.
   - **Why `popover="manual"` instead of `popover="auto"`**: Opening a `popover="auto"` element light-dismisses the host page's own open `popover="auto"` login modals or dropdowns. `popover="manual"` never interferes with page popovers.
   - Reset UA popover defaults inside the Shadow DOM (`margin: 0; padding: 0; border: 0; inset: auto; overflow: visible;`).
   - **Fallback**: When `typeof el.showPopover !== "function"` (older environments or test DOMs such as `happy-dom`), fall back cleanly to `position: fixed; z-index: 2147483647;` with `[hidden]` visibility toggling.

### Trigger Icon Positioning and Right-Edge Obstacle Avoidance

Anchor the `20px × 20px` trigger button inside the focused input using `input.getBoundingClientRect()`:

- **Minimum input size**: Do not show the icon if `rect.width < 80` or `rect.height < 20`, or if the input is outside the visible viewport.
- **Vertical centering**: `top = rect.top + (rect.height - 20) / 2`.
- **RTL awareness**: Read `getComputedStyle(input).direction`. Anchor on the right inner edge for `ltr` and mirror to the left inner edge for `rtl`.
- **Base horizontal inset**: `borderEdge + 6px` from the inner edge (`borderRightWidth` in LTR).
- **Right-edge obstacle detection (zero mutation)**:
  - Many login inputs place a site-built "Show password" eye button, clear button, or status checkmark inside the input's right edge.
  - Before computing `left`, inspect direct sibling elements of `input` inside `input.parentElement` (and one parent level up if that wrapper tightly encloses the input height within `±8px`).
  - Look for visible elements (`button`, `[role="button"]`, `a`, `label`, `svg`, or `span` with interactive cursor/children) whose bounding rect overlaps the trailing 45% strip of `input` vertically and horizontally.
  - If an overlapping control exists (for example, an eye icon occupying `elRect.left..elRect.right`), place GoVault's trigger `4px` to the left of the leftmost overlapping control (`left = elRect.left - 20 - 4`), clamped so the icon never crosses the horizontal midpoint of the input.
  - This prevents GoVault from covering password reveal icons without touching the input's CSS.

### Dropdown Menu Positioning (Flip and Clamp)

Position `div.gv-menu` relative to `input.getBoundingClientRect()` and the layout viewport (`visualViewport` when present, else `window.innerWidth`/`innerHeight`):

- **Width**: `clamp(260px, rect.width, 340px)`, further clamped to `viewportWidth - 16px`.
- **Vertical placement**:
  - Default below input: `top = rect.bottom + 4`.
  - Flip above input (`top = rect.top - menuHeight - 4`) when `spaceBelow < menuHeight + 8` and `spaceAbove > spaceBelow`.
  - Set `max-height = Math.min(248, availableVerticalSpace - 12)` so long match lists scroll inside the menu instead of clipping off-screen.
- **Horizontal placement**:
  - Align `left = rect.left` (or `rect.right - menuWidth` in RTL).
  - Clamp `left = Math.max(8, Math.min(left, viewportWidth - menuWidth - 8))`.
- **Auto-hide on scroll-out or collapse**: On reposition, if `!input.isConnected`, `rect.width <= 1`, `rect.height <= 1`, or the input rect leaves the viewport, hide both trigger and menu immediately.

---

## 3. Coexisting with Browser Native Autofill Dropdowns

### How Chrome 120+ and Firefox 128+ Native Dropdowns Work

Both browsers render native password and autofill popups in **browser chrome**, outside the web rendering tree. Even a top-layer `popover="manual"` element paints **underneath** browser-chrome popups.

| Technique | Chrome 120+ | Firefox 128+ | Verdict |
| --- | --- | --- | --- |
| Set `autocomplete="off"` on login inputs | Ignored for login and password forms | Ignored for saved logins; sometimes hides form history | **Reject** — ineffective on logins and mutates host DOM |
| Set non-standard `autocomplete="nope"` / `"one-time-code"` | Unreliable on password fields; breaks site scripts and a11y | Breaks form semantics and site scripts | **Reject** — violates zero-mutation rule and causes regressions |
| Disable browser autofill via `chrome.privacy` API | Requires extra `"privacy"` permission and alters global browser settings | Different API surface; intrusive | **Reject** — violates least privilege |
| Auto-open extension menu immediately on `focusin` | Collides with Chrome's native popup whenever Chrome has saved logins or email history | Collides with Firefox's native popup on saved logins | **Reject as default** — causes stacked "fighting dropdowns" |
| **Icon-first on focus; click icon (or `Alt+ArrowDown`) to open menu** | Zero collision on focus; clicking icon lands outside input hit-box and dismisses native popup | Zero collision on focus; clicking icon dismisses native popup | **Adopt** — cleanest, zero-fight UX |

### Why Icon-First + `mousedown.preventDefault()` Eliminates Fighting Dropdowns

1. **On `focusin`**:
   - GoVault renders **only** the compact `20px × 20px` inline trigger icon inside the input edge.
   - If Chrome or Firefox opens its native autofill popup below the input, nothing overlaps and keyboard focus is never stolen.
   - The user can type, tab past the field, or use native autofill without GoVault covering the password field or submit button below.
2. **Clicking the GoVault icon**:
   - The trigger icon lives in a top-layer popover outside the `<input>` hit-test region.
   - When the user clicks the icon, the browser treats the pointer event as a click outside the `<input>` and **dismisses any open native autofill popup**.
   - GoVault's `mousedown` handler on the trigger and menu rows calls `event.preventDefault()`, so `document.activeElement` **stays on the `<input>`**. Because the `<input>` never blurs and re-focuses, Chrome and Firefox do **not** bounce open a fresh native popup on top of GoVault's menu.
3. **Keyboard-only open without conflict**:
   - While the trigger icon is visible and the menu is closed, pressing `Alt+ArrowDown` opens the GoVault menu (standard ARIA combobox open shortcut that does not collide with browser native `ArrowDown`).
   - Users who want one-keystroke autofill can also use the existing `autofill_login` browser command shortcut.
4. **Immediate dismissal and typing behavior**:
   - Dismiss the menu immediately on `Escape`, outside click, `<form>` submit, input blur (`focusout`), or window blur.
   - While the menu is open on a **username** input, typing filters the displayed matches case-insensitively against `name` and `username`. If zero matches remain, collapse the menu automatically (keeping only the subtle icon) so it never blocks typing.
   - While the menu is open on a **password** input, typing dismisses the menu immediately (never filter against password characters).
   - **Per-focus dismissal**: Dismissing with `Escape` or outside click closes the menu and does not re-open it during that focus session unless the user explicitly clicks the icon or presses `Alt+ArrowDown`.

### Locked and Empty States (Non-Nagging)

| Vault / Setting State | On Focus Behavior | On Icon Click |
| --- | --- | --- |
| `inlineAutofillEnabled === false` | Render nothing (zero DOM) | — |
| `signed_out` | Render nothing (zero DOM) | — |
| `unlocked`, `0` matches | Render nothing (zero DOM) | — |
| `unlocked`, `≥ 1` matches | Show brand-blue GoVault trigger icon | Open match list dropdown |
| `locked` + **strong** login field (`type="password"` except `new-password`, `autocomplete` username/current-password, or username paired with password in same `<form>`) | Show subtle muted grey GoVault trigger icon (never auto-open) | Open compact 1-row card: *"GoVault is locked — Open the GoVault toolbar icon to unlock."* |
| `locked` + weak/generic text or email field | Render nothing (zero nagging on newsletter or comment fields) | — |

### User Setting

Add `inlineAutofillEnabled: boolean` (default `true`) to `UserSettings` in `src/core/session/session.ts` and expose a toggle switch under **Autofill & Clipboard** in `entrypoints/options/App.vue`:

- **Label**: `Show inline autofill icon`
- **Description**: `Show a GoVault button inside login fields to pick saved logins.`

---

## 4. Lightweight, Battery-Friendly Lifecycle

### Zero Idle Work on Non-Login Pages

```text
Page load (every http/https tab, top frame only)
  └─ Attach ONE capture listener: document.addEventListener("focusin", onFocusIn, true)
     (Zero DOM queries, zero MutationObserver, zero timers, zero IPC, zero Shadow DOM)

User focuses an element
  └─ Fast O(1) guard in classifyLoginInput(target):
       1. target instanceof HTMLInputElement? (reject textarea, div, button immediately)
       2. type in {"password", "", "text", "email", "tel"}?
       3. !disabled && !readOnly?
       4. !isExcludedInput(target)? (search, otp, captcha, cc-*, combobox, q/query)
       5. Login hint or same-<form> password partner?
       6. isVisibleEditableInput(target, true)?
     If null -> STOP (zero IPC, zero Shadow DOM)

Candidate login input focused
  └─ Check short-lived in-memory cache (href === location.href && age < 3000ms)
     If miss -> send ONE IPC message: { type: "content/list-matches" }
     (Discard stale async response if focus changed while in flight via requestSeq)
  └─ If unlocked with matches (or locked on strong login input):
       1. Lazily create <govault-autofill-host> + closed Shadow DOM (once per document)
       2. Position and show trigger icon
       3. Attach active-session observers ONLY while visible:
            - ResizeObserver on activeInput
            - window scroll (capture, passive) + resize (passive) + visualViewport scroll/resize
            - document keydown (capture) + pointerdown (capture)
            - activeInput input + focusout + form submit
            - window blur + document visibilitychange
       4. Throttle geometry updates to 1 per animation frame (requestAnimationFrame)

User fills, blurs, scrolls input out of view, or switches tabs
  └─ Hide menu and trigger immediately
  └─ Cancel pending rAF, disconnect ResizeObserver, remove all active-session listeners
  └─ On window blur or document hidden: clear short-lived match cache
     (Guarantees fresh state after unlocking in popup or toggling Options)
```

### Why Cache Clearing on `window.blur` / `visibilitychange` Avoids Background Broadcasts

Broadcasting vault lock/unlock events to every open tab wakes idle content scripts and wastes battery. Instead:

- The content script keeps `lastFetch` for at most `3000 ms` on the same `location.href` (so tabbing from username to password reuses the match list with zero extra IPC).
- Opening the GoVault popup or switching to the Options tab always triggers `window.blur` or `visibilitychange` (`hidden`), which clears `lastFetch` immediately.
- Returning to the login field fetches fresh state in one round-trip.
- If `content/fill-item` returns `LOCKED` or `REVISION_MISMATCH`, the controller clears `lastFetch` and re-fetches immediately.

### Bundle Size Budget (`content.js`)

| Component | Current / Projected Minified Size |
| --- | --- |
| Existing `content.js` (WXT wrapper + `detect.ts` + `fill.ts`) | `6.7 kB` |
| `detect.ts` + `fill.ts` additions (`classifyLoginInput`, targeted fill) | `+1.5 kB` |
| `src/autofill/position.ts` (trigger + menu geometry, obstacle check) | `+1.8 kB` |
| `src/autofill/overlay-view.ts` (closed Shadow DOM, CSS, SVG, rows) | `+4.5 kB` |
| `src/autofill/inline-controller.ts` (lifecycle, keyboard nav, filter) | `+3.5 kB` |
| `entrypoints/content.ts` wiring | `+0.5 kB` |
| **Total `content.js` budget** | **~15–18 kB minified** (**hard cap: 20 kB**, ~5–6 kB gzip) |

No Vue, Reka UI, Lucide Vue, or Tailwind runtime may be imported by `entrypoints/content.ts` or `src/autofill/`.

---

## 5. Security and Trust Boundaries

### Isolation and Least Privilege

1. **Closed Shadow DOM**: Host page JavaScript cannot inspect match titles, usernames, or DOM nodes inside the overlay (`host.shadowRoot` is inaccessible). Content scripts run in an isolated world with unpatched DOM prototypes.
2. **Safe DOM construction**: Render all vault strings (`name`, `username`, error text) exclusively through `textContent`. Never pass vault strings to `innerHTML`.
3. **Top-frame restriction (`frameId === 0`)**:
   - `entrypoints/content.ts` keeps `allFrames: false`.
   - `src/core/messaging/protocol.ts` additionally rejects `content/list-matches` and `content/fill-item` when `sender.frameId !== undefined && sender.frameId !== 0` with error code `FORBIDDEN`.
4. **Background-derived URL**:
   - `content/list-matches` and `content/fill-item` ignore any `url` property sent in the payload.
   - Background resolves the URL strictly from `sender.url` (falling back to `sender.tab.url` only for top-level frames).
5. **Trusted gesture gate**:
   - Trigger click, menu item click, and `Enter` key fill all check `event.isTrusted === true`.
   - Synthetic events dispatched by page scripts are ignored.
   - `content/fill-item` is never called automatically on `focusin` or hover.
6. **Background re-verification and TOTP auto-copy on `content/fill-item`**:
   - Background calls `backend.getLoginSecret({ url, id, revision })`, which re-verifies unlocked state, active login cipher, `revision`, URI match against `sender.url`, and `hidePasswords` collection permission (`PASSWORD_HIDDEN`).
   - If `settings.copyTotpOnAutofill` is `true`, background fetches `backend.getTotp({ url, id, revision })` (ignoring `NO_TOTP`) and copies the code via `onClipboardCopy` (Firefox `navigator.clipboard` or Chrome short-lived offscreen document closed immediately after write) and schedules the clipboard clear alarm.
   - The TOTP code is **never** sent to the content script.
   - The content script writes `{ username, password }` via the native `HTMLInputElement.prototype` value setter and drops local references immediately.

### Protocol Contract (`src/core/messaging/protocol.ts`)

Keep the existing two least-privilege content messages with hardened Slice 1 behavior:

- **`content/list-matches`**:
  - Rejects `sender.frameId !== undefined && sender.frameId !== 0` -> `{ ok: false, error: { code: "FORBIDDEN", ... } }`.
  - Checks `settings.inlineAutofillEnabled` first -> if `false`, returns `{ ok: false, error: { code: "INLINE_DISABLED", ... } }` without disclosing vault lock state.
  - Otherwise returns `{ ok: true, data: MatchSummary[] }` when unlocked, or existing `LOCKED` / `SIGNED_OUT` errors.
- **`content/fill-item`** (`{ id, revision }`):
  - Rejects `sender.frameId !== undefined && sender.frameId !== 0` -> `FORBIDDEN`.
  - Verifies `sender.url`, `revision`, and `hidePasswords` via `backend.getLoginSecret`.
  - Triggers optional background TOTP auto-copy + clipboard clear alarm when `settings.copyTotpOnAutofill` is enabled.
  - Returns `{ ok: true, data: LoginSecret }`.
- **`content/apply-fill`** (Background -> Content, existing):
  - When a popup, context-menu, or shortcut fill runs, also dismisses any open inline overlay so UI state stays consistent.

---

## 6. Keyboard Navigation, Accessibility, and Visual Styling

### Keyboard Contract

Focus remains on the host `<input>` at all times (`trigger` and menu items use `tabindex="-1"`).

| Context | Key | Behavior |
| --- | --- | --- |
| Icon visible, menu closed | `Alt+ArrowDown` | Open menu and highlight first item (if `event.isTrusted`) |
| Menu open | `ArrowDown` | Move highlight to next item (wrap to first); `preventDefault()` |
| Menu open | `ArrowUp` | Move highlight to previous item (wrap to last); `preventDefault()` |
| Menu open | `Enter` | Fill highlighted item if `event.isTrusted === true` and item exists; `preventDefault()` |
| Menu open | `Escape` | Close menu, keep input focus, mark per-focus dismissed; `preventDefault()` |
| Menu open | `Tab` / `Shift+Tab` | Close menu and allow normal browser tab navigation (do not call `preventDefault()`) |

### Accessibility

- Trigger button: `type="button"`, `tabindex="-1"`, `aria-label="GoVault autofill"` (or `"GoVault is locked"`), `aria-haspopup="listbox"`, `aria-expanded`.
- Menu container: `role="listbox"` with `aria-label="Matching GoVault logins"` (or `role="status"` in locked state).
- Menu rows: `role="option"`, `aria-selected="true|false"`.

### Visual Styling (Matching GoVault Desktop and `src/styles/tailwind.css`)

All styles live inside the closed Shadow DOM stylesheet and adapt automatically via `@media (prefers-color-scheme: dark)`:

- **Tokens**: Mirror `src/styles/tailwind.css` (`--gv-surface`, `--gv-panel`, `--gv-inset`, `--gv-line`, `--gv-line-soft`, `--gv-fg`, `--gv-fg2`, `--gv-fg3`, `--gv-accent`, `--gv-accent-soft`, `--gv-fill`, `--gv-fill-strong`, `--gv-danger`, `--gv-danger-soft`).
- **Font**: `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif`, base `12.5px`, `-webkit-font-smoothing: antialiased`.
- **Inline trigger icon**:
  - `20px × 20px`, `border-radius: 5px`, inline GoVault shield-with-keyhole SVG (matching `src/ui/BrandEmblem.vue`).
  - Unlocked with matches: brand gradient `linear-gradient(160deg, #3f7dff, #1748b8)`, subtle hover brighten (`opacity: 0.92` -> `1`), soft shadow.
  - Locked: neutral surface `--gv-inset`, border `--gv-line`, muted icon `--gv-fg3`.
- **Dropdown menu**:
  - `background: var(--gv-surface)`, `border: 1px solid var(--gv-line)`, `border-radius: 10px`, soft elevation shadow (`0 10px 28px rgba(0, 0, 0, 0.14)` in light, `0 12px 32px rgba(0, 0, 0, 0.45)` in dark), `padding: 4px`.
  - **Item row**: compact `38px` height, `border-radius: 7px`, `gap: 9px`, `padding: 5px 8px`.
    - Leading `24px × 24px` rounded monogram avatar using the same FNV-1a palette as `src/ui/ItemEmblem.vue`.
    - Two-line text block: `name` (`12.5px`, `font-weight: 500`, `--gv-fg`, ellipsis) and `username` (`11.5px`, `--gv-fg2`, ellipsis).
    - Optional trailing `2FA` pill (`10px`, `--gv-accent-soft` / `--gv-accent`) when `match.hasTotp` is `true`.
    - Active / hovered row: `background: var(--gv-accent-soft)` (keyboard active) or `var(--gv-fill)` (hover).
  - **Locked card**: single compact row with muted GoVault emblem, `"GoVault is locked"`, and `"Open the GoVault toolbar icon to unlock."`
  - **Error row** (for `PASSWORD_HIDDEN`, `ORIGIN_MISMATCH`, etc.): compact banner using `--gv-danger-soft` and `--gv-danger`.

---

## 7. Focused Test Plan

Keep tests fast, behavior-focused, and layered under Vitest (`happy-dom`):

1. **Detection and targeted fill (`tests/autofill.test.ts`)**:
   - `classifyLoginInput`: classifies password, email/username, and form-paired text fields; rejects search, OTP, captcha, readonly, disabled, hidden, and generic non-login text inputs.
   - `strong` flag: distinguishes strong login fields from generic email inputs for locked-state behavior.
   - `detectLoginFieldsForInput` / `applyLoginFill(doc, creds, targetInput)`: fills the exact targeted form when a page has both a login form and a signup form, plus 2-step standalone username and standalone password forms.
2. **Geometry and obstacle positioning (`tests/inline-position.test.ts`)**:
   - Trigger placement for LTR and RTL inputs, hiding on tiny or off-screen inputs.
   - Right-edge sibling obstacle avoidance (shifts GoVault icon left of an overlapping password-reveal button without crossing the input midpoint).
   - Menu viewport flipping (below vs above) and horizontal/vertical clamping.
3. **Overlay controller and zero-mutation invariants (`tests/inline-overlay.test.ts`)**:
   - Zero-work invariant: mounting controller attaches only `focusin`; focusing a search or non-login input performs zero IPC calls and creates zero Shadow DOM hosts.
   - Zero-mutation invariant: snapshot host `<input>` attributes, `style.cssText`, `parentElement`, and `document.head.childElementCount` before and after focus, open, filter, and fill — assert they are identical.
   - Closed Shadow DOM + Popover API path (mocked `showPopover`/`hidePopover`) and fallback path (`position: fixed`).
   - Native-autofill coexistence: `mousedown` on trigger/row calls `preventDefault()`; `Escape`, outside click, typing on password input, and zero-match username filtering dismiss cleanly.
   - Security gate: untrusted clicks (`isTrusted: false`) and untrusted `Enter` key events never call `content/fill-item`; trusted click and trusted `Enter` call `content/fill-item` with `{ id, revision }` and fill the targeted input.
   - Locked state: shows muted icon on strong login inputs only; clicking opens locked card without calling `content/fill-item`.
   - Listener cleanup: `ResizeObserver.disconnect()` runs on blur/hide; `window.blur` clears the short-lived match cache.
4. **Protocol and settings (`tests/backend.test.ts`, `tests/session.test.ts`)**:
   - `inlineAutofillEnabled` defaults to `true`, persists, and sanitizes invalid values.
   - `content/list-matches` returns `INLINE_DISABLED` when disabled and `FORBIDDEN` for non-zero `frameId`.
   - `content/fill-item` rejects non-zero `frameId`, enforces `sender.url`, `revision`, and `hidePasswords`, and triggers `onClipboardCopy` when `copyTotpOnAutofill` is enabled without returning the TOTP code to the content script.

---

## 8. Implementation Steps and Acceptance Criteria

### Implementation Steps

1. **Settings and Options toggle**:
   - Add `inlineAutofillEnabled` (default `true`) to `UserSettings` in `src/core/session/session.ts`.
   - Add the `"Show inline autofill icon"` switch to `entrypoints/options/App.vue`.
2. **Background protocol hardening**:
   - Update `content/list-matches` and `content/fill-item` in `src/core/messaging/protocol.ts` to enforce top-frame `frameId === 0`, check `inlineAutofillEnabled`, and trigger optional TOTP auto-copy + clipboard clear on `content/fill-item`.
3. **Detection and targeted fill**:
   - Add `classifyLoginInput` and `detectLoginFieldsForInput` to `src/autofill/detect.ts`.
   - Extend `applyLoginFill` in `src/autofill/fill.ts` to accept an optional `targetInput`.
4. **Pure TypeScript overlay modules**:
   - Add `src/autofill/position.ts` (trigger, right-edge obstacle offset, menu flip/clamp).
   - Add `src/autofill/overlay-view.ts` (lazy closed Shadow DOM host, `popover="manual"` with fallback, GoVault Light/Dark CSS, safe `textContent` rendering, `mousedown.preventDefault()`).
   - Add `src/autofill/inline-controller.ts` (single `focusin` entry listener, short-lived cache with `blur`/`visibilitychange` invalidation, race-safe IPC, keyboard nav, filtering, strict `isTrusted` gate, observer teardown).
5. **Content script integration**:
   - Wire `createInlineAutofillController` in `entrypoints/content.ts` and dismiss the overlay when `content/apply-fill` runs.
6. **Tests and build verification**:
   - Add unit and DOM tests in `tests/autofill.test.ts`, `tests/inline-position.test.ts`, `tests/inline-overlay.test.ts`, `tests/backend.test.ts`, and `tests/session.test.ts`.
   - Verify `npm run typecheck`, `npm test`, `npm run build`, and `npm run build:firefox`, and check `content.js` size in both outputs.

### Acceptance Criteria

- [ ] **Zero host mutation**: Focusing, opening, filtering, and filling through the inline overlay leaves host `<input>` attributes, inline styles, DOM parents, and `document.head` completely unchanged.
- [ ] **Closed Shadow DOM + top layer**: Overlay mounts lazily inside `attachShadow({ mode: "closed" })` on `document.documentElement` using `popover="manual"` (with `position: fixed; z-index: 2147483647` fallback) and paints cleanly above page `<dialog>` modals without dismissing page popovers.
- [ ] **Zero native autofill fight**: Focusing a login input shows only the subtle trigger icon (never auto-opens a colliding dropdown); clicking the icon keeps focus on the input via `mousedown.preventDefault()` while opening the menu cleanly; `Escape`, outside click, typing mismatch, and form submit dismiss immediately.
- [ ] **Zero idle work**: Non-login pages execute zero DOM scans, zero `MutationObserver` watches, and zero background IPC calls; scroll/resize/`ResizeObserver` listeners attach only while visible and tear down on hide/blur.
- [ ] **Security invariants**: Untrusted events (`isTrusted === false`) cannot trigger fills; `content/list-matches` and `content/fill-item` enforce `frameId === 0` and `sender.url`; `content/fill-item` re-verifies `revision` and `hidePasswords` and performs optional TOTP auto-copy + clipboard clear in background without sending TOTP codes to the page.
- [ ] **Options toggle**: Disabling `inlineAutofillEnabled` immediately prevents the inline overlay from appearing.
- [ ] **Bundle size budget**: Built `.output/chrome-mv3/content-scripts/content.js` and `.output/firefox-mv3/content-scripts/content.js` each stay **under 20 kB minified** with zero Vue or Tailwind imports.
- [ ] **Quality checks**: `npm run typecheck`, `npm test`, `npm run build`, and `npm run build:firefox` all pass cleanly.
