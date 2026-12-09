import type { SavePromptMetadata } from "../core/messaging/pending-save";

const HOST_TAG = "govault-save-host";
const SVG_NS = "http://www.w3.org/2000/svg";
const SAVED_HIDE_DELAY_MS = 1600;
const PROMPT_AUTO_DISMISS_MS = 25_000;
const HOST_STYLE =
  "all:initial!important;position:fixed!important;top:0!important;left:0!important;width:0!important;height:0!important;overflow:visible!important;pointer-events:none!important;z-index:2147483647!important;";

const CSS =
  `:host{all:initial;color-scheme:light dark;--s:#fff;--i:#f0f0f3;--l:#00000017;--f:#1d1d1f;--f2:#6e6e73;--a:#175ddc;--ah:#134eb8;--h:#0000000c;--d:#d93025;--ds:#d930251a;--ok:#188038;--oks:#1880381a;--sh:0 12px 32px #00000029;font:13px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}` +
  `@media(prefers-color-scheme:dark){:host{--s:#1c1c1e;--i:#2a2a2e;--l:#ffffff1a;--f:#f2f2f4;--f2:#a1a1a8;--a:#4c8dff;--ah:#3b7df0;--h:#ffffff12;--d:#ff6b5e;--ds:#ff6b5e24;--ok:#34c759;--oks:#34c75924;--sh:0 14px 36px #00000080}}` +
  `*{box-sizing:border-box}` +
  `.c{margin:0;padding:12px 14px;position:fixed;top:12px;right:12px;inset:12px 12px auto auto;z-index:2147483647;width:316px;max-width:calc(100vw - 24px);pointer-events:auto;background:var(--s);color:var(--f);border:1px solid var(--l);border-radius:12px;box-shadow:var(--sh);font:inherit}` +
  `.hd{display:flex;align-items:center;gap:9px}` +
  `.ic{width:24px;height:24px;border-radius:6px;flex-shrink:0;display:inline-flex;align-items:center;justify-content:center;color:#fff;background:linear-gradient(160deg,#3f7dff,#1748b8)}` +
  `.ic.ok{background:var(--oks);color:var(--ok)}` +
  `svg{width:14px;height:14px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}` +
  `.ti{flex:1;min-width:0;font-weight:600;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}` +
  `.x{width:24px;height:24px;padding:0;border:0;border-radius:6px;background:0;color:var(--f2);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;font-size:16px;line-height:1}` +
  `.x:hover{background:var(--h);color:var(--f)}` +
  `.bd{margin-top:8px;padding:7px 9px;border-radius:8px;background:var(--i);display:flex;flex-direction:column;gap:2px}` +
  `.nm,.us{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}` +
  `.nm{font-weight:500;font-size:12.5px;color:var(--f)}` +
  `.us{font-size:11.5px;color:var(--f2)}` +
  `.er{margin-top:8px;padding:6px 8px;border-radius:6px;background:var(--ds);color:var(--d);font-size:11.5px}` +
  `.ac{margin-top:10px;display:flex;justify-content:flex-end;gap:8px}` +
  `.bt{height:30px;padding:0 12px;border-radius:7px;font:inherit;font-size:12.5px;font-weight:500;cursor:pointer;border:1px solid transparent}` +
  `.bt:disabled{opacity:.6;cursor:default}` +
  `.sc{background:var(--i);color:var(--f);border-color:var(--l)}.sc:hover:not(:disabled){background:var(--h)}` +
  `.pr{background:var(--a);color:#fff}.pr:hover:not(:disabled){background:var(--ah)}`;

export interface SaveToastCallbacks {
  onConfirm(prompt: SavePromptMetadata, event: MouseEvent): void;
  onDismiss(prompt: SavePromptMetadata): void;
}

export interface SaveToastView {
  show(prompt: SavePromptMetadata): void;
  setSaving(saving: boolean): void;
  showError(message: string): void;
  showSaved(itemName: string): void;
  hide(): void;
  isVisible(): boolean;
  destroy(): void;
}

function setAttrs(el: Element, attrs: Record<string, string>): void {
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, v);
  }
}

function createSvgIcon(doc: Document, kind: "shield" | "check"): SVGElement {
  const ns = (tag: string, attrs: Record<string, string>) => {
    const el = doc.createElementNS(SVG_NS, tag);
    setAttrs(el, attrs);
    return el;
  };
  const svg = ns("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
  if (kind === "check") {
    svg.append(ns("path", { d: "M20 6 9 17l-5-5" }));
    return svg;
  }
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

export function createSaveToastView(
  doc: Document,
  win: Window,
  callbacks: SaveToastCallbacks,
): SaveToastView {
  let host: HTMLElement | null = null;
  let card: HTMLDivElement | null = null;
  let primaryBtn: HTMLButtonElement | null = null;
  let errorEl: HTMLDivElement | null = null;
  let currentPrompt: SavePromptMetadata | null = null;
  let hideTimer: number | null = null;
  let deadlineAt: number | null = null;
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

  function clearHideTimer(): void {
    if (hideTimer !== null) {
      win.clearTimeout(hideTimer);
      hideTimer = null;
    }
  }

  function scheduleAutoDismiss(): void {
    clearHideTimer();
    if (deadlineAt === null) {
      return;
    }
    const remaining = deadlineAt - Date.now();
    if (remaining <= 0) {
      const active = currentPrompt;
      hide();
      if (active) {
        callbacks.onDismiss(active);
      }
      return;
    }
    hideTimer = win.setTimeout(() => {
      const active = currentPrompt;
      hide();
      if (active) {
        callbacks.onDismiss(active);
      }
    }, remaining);
  }

  function onKeyDown(event: KeyboardEvent): void {
    if (event.key !== "Escape") {
      return;
    }
    event.preventDefault();
    const prompt = currentPrompt;
    hide();
    if (prompt) {
      callbacks.onDismiss(prompt);
    }
  }

  function detachKeyListener(): void {
    if (keyListenerAttached) {
      doc.removeEventListener("keydown", onKeyDown, true);
      keyListenerAttached = false;
    }
  }

  function mountHost(): HTMLDivElement {
    hide();
    const h = doc.createElement(HOST_TAG);
    h.setAttribute("style", HOST_STYLE);
    const root = h.attachShadow({ mode: "closed" });

    const style = doc.createElement("style");
    style.textContent = CSS;

    const c = make("div", "c", undefined, {
      popover: "manual",
      role: "dialog",
      "aria-label": "GoVault save login",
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
    clearHideTimer();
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
    errorEl = null;
    currentPrompt = null;
    deadlineAt = null;
  }

  return {
    show(prompt) {
      const c = mountHost();
      currentPrompt = prompt;

      const isUpdate = prompt.mode === "update";
      const titleText = isUpdate ? "Update login?" : "Save login?";
      const primaryLabel = isUpdate ? "Update" : "Save";
      c.setAttribute("aria-label", titleText);

      const header = make("div", "hd");
      const icon = make("span", "ic", undefined, { "aria-hidden": "true" });
      icon.append(createSvgIcon(doc, "shield"));

      const title = make("span", "ti", titleText);
      const closeBtn = make("button", "x", "×", {
        type: "button",
        "aria-label": "Close",
      });
      closeBtn.addEventListener("click", () => {
        const active = currentPrompt;
        hide();
        if (active) {
          callbacks.onDismiss(active);
        }
      });
      header.append(icon, title, closeBtn);

      const body = make("div", "bd");
      body.append(make("div", "nm", prompt.itemName || prompt.host));
      const subtitle = prompt.username || prompt.host;
      if (subtitle && subtitle !== (prompt.itemName || prompt.host)) {
        body.append(make("div", "us", subtitle));
      } else if (prompt.username) {
        body.append(make("div", "us", prompt.username));
      }

      const actions = make("div", "ac");
      const dismissBtn = make("button", "bt sc", "Not now", { type: "button" });
      dismissBtn.addEventListener("click", () => {
        const active = currentPrompt;
        hide();
        if (active) {
          callbacks.onDismiss(active);
        }
      });

      const confirmBtn = make("button", "bt pr", primaryLabel, { type: "button" });
      confirmBtn.addEventListener("click", (event) => {
        if (!event.isTrusted || !currentPrompt) {
          return;
        }
        callbacks.onConfirm(currentPrompt, event);
      });

      actions.append(dismissBtn, confirmBtn);
      c.append(header, body, actions);
      primaryBtn = confirmBtn;

      deadlineAt = Date.now() + PROMPT_AUTO_DISMISS_MS;
      scheduleAutoDismiss();
    },

    setSaving(saving) {
      if (!primaryBtn) {
        return;
      }
      if (saving) {
        clearHideTimer();
      }
      primaryBtn.disabled = saving;
      if (currentPrompt) {
        primaryBtn.textContent = saving
          ? "Saving..."
          : currentPrompt.mode === "update"
            ? "Update"
            : "Save";
      }
    },

    showError(message) {
      if (!card) {
        return;
      }
      if (primaryBtn) {
        primaryBtn.disabled = false;
        if (currentPrompt) {
          primaryBtn.textContent = currentPrompt.mode === "update" ? "Update" : "Save";
        }
      }
      if (!errorEl) {
        errorEl = make("div", "er", message, { role: "alert" });
        const actions = card.querySelector(".ac");
        if (actions) {
          card.insertBefore(errorEl, actions);
        } else {
          card.append(errorEl);
        }
      } else {
        errorEl.textContent = message;
      }
      scheduleAutoDismiss();
    },

    showSaved(itemName) {
      if (!card) {
        return;
      }
      clearHideTimer();
      deadlineAt = null;
      currentPrompt = null;
      primaryBtn = null;
      errorEl = null;

      card.setAttribute("role", "status");
      card.setAttribute("aria-label", "Saved");
      card.replaceChildren();

      const header = make("div", "hd");
      const icon = make("span", "ic ok", undefined, { "aria-hidden": "true" });
      icon.append(createSvgIcon(doc, "check"));
      const text = itemName ? `Saved to GoVault (${itemName})` : "Saved to GoVault";
      header.append(icon, make("span", "ti", text));
      card.append(header);

      hideTimer = win.setTimeout(() => {
        hide();
      }, SAVED_HIDE_DELAY_MS);
    },

    hide,

    isVisible: () => !!host?.isConnected,

    destroy() {
      hide();
    },
  };
}
