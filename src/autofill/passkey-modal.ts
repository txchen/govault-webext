import type { PasskeyCandidate, PasskeySaveTarget } from "../core/passkey/types";

const HOST_TAG = "govault-passkey-host";
const SVG_NS = "http://www.w3.org/2000/svg";
const HOST_STYLE =
  "all:initial!important;position:fixed!important;top:0!important;left:0!important;width:0!important;height:0!important;overflow:visible!important;pointer-events:none!important;z-index:2147483647!important;";

const CSS =
  `:host{all:initial;color-scheme:light dark;--s:#fff;--i:#f0f0f3;--l:#00000017;--f:#1d1d1f;--f2:#6e6e73;--a:#175ddc;--ah:#134eb8;--as:#175ddc14;--h:#0000000c;--d:#d93025;--ds:#d930251a;--sh:0 12px 32px #00000029;font:13px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}` +
  `@media(prefers-color-scheme:dark){:host{--s:#1c1c1e;--i:#2a2a2e;--l:#ffffff1a;--f:#f2f2f4;--f2:#a1a1a8;--a:#4c8dff;--ah:#3b7df0;--as:#4c8dff1f;--h:#ffffff12;--d:#ff6b5e;--ds:#ff6b5e24;--sh:0 14px 36px #00000080}}` +
  `*{box-sizing:border-box}` +
  `.c{margin:0;padding:12px 14px;position:fixed;top:12px;right:12px;inset:12px 12px auto auto;z-index:2147483647;width:340px;max-width:calc(100vw - 24px);pointer-events:auto;background:var(--s);color:var(--f);border:1px solid var(--l);border-radius:12px;box-shadow:var(--sh);font:inherit}` +
  `.hd{display:flex;align-items:center;gap:9px}` +
  `.ic{width:24px;height:24px;border-radius:6px;flex-shrink:0;display:inline-flex;align-items:center;justify-content:center;color:#fff;background:linear-gradient(160deg,#3f7dff,#1748b8)}` +
  `svg{width:14px;height:14px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}` +
  `.ti{flex:1;min-width:0;font-weight:600;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}` +
  `.x{width:24px;height:24px;padding:0;border:0;border-radius:6px;background:0;color:var(--f2);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;font-size:16px;line-height:1}` +
  `.x:hover{background:var(--h);color:var(--f)}` +
  `.sub{margin-top:4px;font-size:11.5px;color:var(--f2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}` +
  `.bd{margin-top:8px;padding:8px 10px;border-radius:8px;background:var(--i);display:flex;flex-direction:column;gap:2px}` +
  `.nm,.us{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}` +
  `.nm{font-weight:500;font-size:12.5px;color:var(--f)}` +
  `.us{font-size:11.5px;color:var(--f2)}` +
  `.lb{display:block;margin-top:8px;margin-bottom:4px;font-size:11.5px;font-weight:500;color:var(--f2)}` +
  `.sel{width:100%;height:30px;padding:0 8px;border-radius:7px;border:1px solid var(--l);background:var(--s);color:var(--f);font:inherit;font-size:12px}` +
  `.ls{margin-top:8px;display:flex;flex-direction:column;gap:6px;max-height:200px;overflow-y:auto}` +
  `.rw{width:100%;padding:8px 10px;border-radius:8px;border:1px solid var(--l);background:var(--i);color:var(--f);text-align:left;cursor:pointer;display:flex;flex-direction:column;gap:2px;font:inherit}` +
  `.rw:hover:not(:disabled){background:var(--as);border-color:var(--a)}` +
  `.rw:disabled{opacity:.65;cursor:not-allowed}` +
  `.rp{font-size:11px;color:var(--d);margin-top:2px}` +
  `.er{margin-top:8px;padding:6px 8px;border-radius:6px;background:var(--ds);color:var(--d);font-size:11.5px}` +
  `.ft{margin-top:10px;display:flex;flex-direction:column;gap:8px}` +
  `.ac{display:flex;justify-content:flex-end;gap:8px}` +
  `.bt{height:30px;padding:0 12px;border-radius:7px;font:inherit;font-size:12.5px;font-weight:500;cursor:pointer;border:1px solid transparent}` +
  `.bt:disabled{opacity:.6;cursor:default}` +
  `.sc{background:var(--i);color:var(--f);border-color:var(--l)}.sc:hover:not(:disabled){background:var(--h)}` +
  `.pr{background:var(--a);color:#fff}.pr:hover:not(:disabled){background:var(--ah)}` +
  `.fb{width:100%;height:28px;padding:0 10px;border-radius:7px;border:1px dashed var(--l);background:transparent;color:var(--f2);font:inherit;font-size:11.5px;cursor:pointer}` +
  `.fb:hover:not(:disabled){background:var(--h);color:var(--f)}`;

export interface PasskeySavePromptOptions {
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName?: string;
  targets: PasskeySaveTarget[];
  onSave(targetCipherId: string | undefined, event: MouseEvent): void;
  onFallback(): void;
  onCancel(): void;
}

export interface PasskeyChooserOptions {
  rpId: string;
  credentials: PasskeyCandidate[];
  onSelect(candidate: PasskeyCandidate, event: MouseEvent): void;
  onFallback(): void;
  onCancel(): void;
}

export interface PasskeyModalView {
  showSave(options: PasskeySavePromptOptions): void;
  showChooser(options: PasskeyChooserOptions): void;
  setBusy(busy: boolean, label?: string): void;
  showError(message: string): void;
  hide(): void;
  isVisible(): boolean;
  destroy(): void;
}

function setAttrs(el: Element, attrs: Record<string, string>): void {
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, v);
  }
}

function createShieldIcon(doc: Document): SVGElement {
  const ns = (tag: string, attrs: Record<string, string>) => {
    const el = doc.createElementNS(SVG_NS, tag);
    setAttrs(el, attrs);
    return el;
  };
  const svg = ns("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
  svg.append(
    ns("path", {
      d: "M12 2.6 4.6 5.4v5.8c0 4.7 3.1 8.6 7.4 10.2 4.3-1.6 7.4-5.5 7.4-10.2V5.4z",
      fill: "currentColor",
      "fill-opacity": "0.2",
    }),
    ns("circle", { cx: "12", cy: "10.6", r: "2.2" }),
    ns("path", { d: "M12 12.8v3.5" }),
  );
  return svg;
}

export function createPasskeyModalView(doc: Document): PasskeyModalView {
  let host: HTMLElement | null = null;
  let card: HTMLDivElement | null = null;
  let primaryBtn: HTMLButtonElement | null = null;
  let primaryDefaultLabel = "";
  let actionButtons: HTMLButtonElement[] = [];
  let errorEl: HTMLDivElement | null = null;
  let cancelCallback: (() => void) | null = null;
  let busy = false;
  let keyListenerAttached = false;

  const make = <K extends keyof HTMLElementTagNameMap>(
    tag: K,
    cls: string,
    text?: string,
    attrs?: Record<string, string>,
  ): HTMLElementTagNameMap[K] => {
    const el = doc.createElement(tag);
    el.className = cls;
    if (text !== undefined) {
      el.textContent = text;
    }
    if (attrs) {
      setAttrs(el, attrs);
    }
    return el;
  };

  function onKeyDown(event: KeyboardEvent): void {
    if (event.key !== "Escape" || busy) {
      return;
    }
    event.preventDefault();
    const cb = cancelCallback;
    hide();
    cb?.();
  }

  function detachKeyListener(): void {
    if (keyListenerAttached) {
      doc.removeEventListener("keydown", onKeyDown, true);
      keyListenerAttached = false;
    }
  }

  function mountHost(ariaLabel: string): HTMLDivElement {
    hide();
    const h = doc.createElement(HOST_TAG);
    h.setAttribute("style", HOST_STYLE);
    const root = h.attachShadow({ mode: "closed" });

    const style = doc.createElement("style");
    style.textContent = CSS;

    const c = make("div", "c", undefined, {
      popover: "manual",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": ariaLabel,
    });

    root.append(style, c);
    (doc.documentElement ?? doc.body)?.append(h);
    host = h;
    card = c;

    try {
      c.showPopover?.();
    } catch {
      c.removeAttribute("popover");
    }

    doc.addEventListener("keydown", onKeyDown, true);
    keyListenerAttached = true;

    return c;
  }

  function hide(): void {
    detachKeyListener();
    if (card) {
      try {
        card.hidePopover?.();
      } catch {
        // Ignore when popover is not open or unsupported.
      }
    }
    host?.remove();
    host = null;
    card = null;
    primaryBtn = null;
    primaryDefaultLabel = "";
    actionButtons = [];
    errorEl = null;
    cancelCallback = null;
    busy = false;
  }

  function buildHeader(
    titleText: string,
    onClose: () => void,
  ): { header: HTMLDivElement; closeBtn: HTMLButtonElement } {
    const header = make("div", "hd");
    const icon = make("span", "ic", undefined, { "aria-hidden": "true" });
    icon.append(createShieldIcon(doc));

    const title = make("span", "ti", titleText);
    const closeBtn = make("button", "x", "×", {
      type: "button",
      "aria-label": "Close",
    });
    closeBtn.addEventListener("click", () => {
      if (busy) {
        return;
      }
      hide();
      onClose();
    });
    header.append(icon, title, closeBtn);
    return { header, closeBtn };
  }

  return {
    showSave(options) {
      const c = mountHost("Save passkey");
      cancelCallback = options.onCancel;

      const { header, closeBtn } = buildHeader("Save passkey?", options.onCancel);
      const body = make("div", "bd");
      body.append(make("div", "nm", options.rpName || options.rpId));
      if (options.rpName && options.rpName !== options.rpId) {
        body.append(make("div", "us", options.rpId));
      }
      const userLine =
        options.userDisplayName &&
        options.userName &&
        options.userDisplayName !== options.userName
          ? `${options.userName} (${options.userDisplayName})`
          : options.userName || options.userDisplayName || "";
      if (userLine) {
        body.append(make("div", "us", userLine));
      }

      c.append(header, body);

      let selectEl: HTMLSelectElement | null = null;
      if (options.targets.length > 0) {
        const label = make("label", "lb", "Save to vault item");
        selectEl = make("select", "sel", undefined, { "aria-label": "Save to vault item" });

        const lowerUser = options.userName.trim().toLowerCase();
        let defaultId = "";
        for (const target of options.targets) {
          const opt = doc.createElement("option");
          opt.value = target.cipherId;
          opt.textContent = target.username
            ? `${target.name} (${target.username})`
            : target.name;
          selectEl.append(opt);
          if (!defaultId && lowerUser && target.username.trim().toLowerCase() === lowerUser) {
            defaultId = target.cipherId;
          }
        }
        const createOpt = doc.createElement("option");
        createOpt.value = "";
        createOpt.textContent = "Create new login item";
        selectEl.append(createOpt);
        selectEl.value = defaultId;

        c.append(label, selectEl);
      }

      const footer = make("div", "ft");
      const actions = make("div", "ac");

      const cancelBtn = make("button", "bt sc", "Cancel", { type: "button" });
      cancelBtn.addEventListener("click", () => {
        hide();
        options.onCancel();
      });

      const saveBtn = make("button", "bt pr", "Save passkey", { type: "button" });
      saveBtn.addEventListener("click", (event) => {
        if (!event.isTrusted) {
          return;
        }
        const selectedId = selectEl && selectEl.value ? selectEl.value : undefined;
        options.onSave(selectedId, event);
      });

      const fallbackBtn = make("button", "fb", "Use browser/device passkey", { type: "button" });
      fallbackBtn.addEventListener("click", () => {
        hide();
        options.onFallback();
      });

      actions.append(cancelBtn, saveBtn);
      footer.append(actions, fallbackBtn);
      c.append(footer);

      primaryBtn = saveBtn;
      primaryDefaultLabel = "Save passkey";
      actionButtons = [closeBtn, saveBtn, cancelBtn, fallbackBtn];
    },

    showChooser(options) {
      const c = mountHost("Sign in with passkey");
      cancelCallback = options.onCancel;

      const { header, closeBtn } = buildHeader("Sign in with passkey", options.onCancel);
      const sub = make("div", "sub", options.rpId);
      const list = make("div", "ls");

      const rowButtons: HTMLButtonElement[] = [];
      let singleCallable: PasskeyCandidate | null = null;
      const usable = options.credentials.filter((item) => !item.reprompt);
      if (options.credentials.length === 1 && usable.length === 1) {
        singleCallable = usable[0]!;
      }

      for (const cred of options.credentials) {
        const row = make("button", "rw", undefined, { type: "button" });
        const primaryText = cred.userName || cred.itemName || cred.rpId;
        row.append(make("div", "nm", primaryText));
        const secondaryText =
          cred.userDisplayName && cred.userDisplayName !== primaryText
            ? cred.userDisplayName
            : cred.itemName && cred.itemName !== primaryText
              ? cred.itemName
              : "";
        if (secondaryText) {
          row.append(make("div", "us", secondaryText));
        }

        if (cred.reprompt) {
          row.disabled = true;
          row.append(
            make(
              "div",
              "rp",
              "Master password required — use browser/device passkey or disable reprompt in GoVault",
            ),
          );
        } else {
          row.addEventListener("click", (event) => {
            if (!event.isTrusted) {
              return;
            }
            options.onSelect(cred, event);
          });
          rowButtons.push(row);
        }
        list.append(row);
      }

      const footer = make("div", "ft");
      const actions = make("div", "ac");

      const cancelBtn = make("button", "bt sc", "Cancel", { type: "button" });
      cancelBtn.addEventListener("click", () => {
        hide();
        options.onCancel();
      });

      actions.append(cancelBtn);

      if (singleCallable) {
        const target = singleCallable;
        const continueBtn = make("button", "bt pr", "Continue", { type: "button" });
        continueBtn.addEventListener("click", (event) => {
          if (!event.isTrusted) {
            return;
          }
          options.onSelect(target, event);
        });
        actions.append(continueBtn);
        primaryBtn = continueBtn;
        primaryDefaultLabel = "Continue";
        rowButtons.push(continueBtn);
      }

      const fallbackBtn = make("button", "fb", "Use browser/device passkey", { type: "button" });
      fallbackBtn.addEventListener("click", () => {
        hide();
        options.onFallback();
      });

      footer.append(actions, fallbackBtn);
      c.append(header, sub, list, footer);
      actionButtons = [closeBtn, ...rowButtons, cancelBtn, fallbackBtn];
    },

    setBusy(nextBusy, label) {
      busy = nextBusy;
      for (const btn of actionButtons) {
        btn.disabled = nextBusy;
      }
      if (primaryBtn) {
        primaryBtn.textContent = nextBusy ? label ?? "Working..." : primaryDefaultLabel;
      }
    },

    showError(message) {
      if (!card) {
        return;
      }
      busy = false;
      for (const btn of actionButtons) {
        btn.disabled = false;
      }
      if (primaryBtn) {
        primaryBtn.textContent = primaryDefaultLabel;
      }
      if (!errorEl) {
        errorEl = make("div", "er", message, { role: "alert" });
        const footer = card.querySelector(".ft");
        if (footer) {
          card.insertBefore(errorEl, footer);
        } else {
          card.append(errorEl);
        }
      } else {
        errorEl.textContent = message;
      }
    },

    hide,

    isVisible: () => !!host?.isConnected,

    destroy() {
      hide();
    },
  };
}
