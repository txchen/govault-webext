import type { MatchSummary } from "../core/backend/types";
import type { MenuPosition, TriggerPosition } from "./position";

const HOST_TAG = "govault-autofill-host";
const SVG_NS = "http://www.w3.org/2000/svg";
const HOST_STYLE =
  "all:initial!important;position:fixed!important;top:0!important;left:0!important;width:0!important;height:0!important;overflow:visible!important;pointer-events:none!important;z-index:2147483647!important;";

const PALETTES =
  "4f8bff1f5fd6,7a7cff4b44d6,a77bff7440dd,f26daac93a7c,ff7a6bd9433a,ffa24de0711b,35c98a16955c,2cc4c4128b9a,6b8aa83f5873".split(
    ",",
  );

const CSS =
  `:host{all:initial;color-scheme:light dark;--s:#fff;--i:#f0f0f3;--l:#00000017;--f:#1d1d1f;--f2:#6e6e73;--f3:#9b9ba1;--a:#175ddc;--as:#175ddc1a;--h:#0000000c;--d:#d93025;--ds:#d930251a;--sh:0 10px 28px #00000024;font:12.5px/1.35 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}` +
  `@media(prefers-color-scheme:dark){:host{--s:#1c1c1e;--i:#2a2a2e;--l:#ffffff16;--f:#f2f2f4;--f2:#a1a1a8;--f3:#6f6f77;--a:#4c8dff;--as:#4c8dff2b;--h:#ffffff0f;--d:#ff6b5e;--ds:#ff6b5e24;--sh:0 12px 32px #00000073}}` +
  `*{box-sizing:border-box}[hidden]{display:none!important}` +
  `.p{margin:0;padding:0;border:0;inset:auto;overflow:visible;position:fixed;z-index:2147483647;pointer-events:auto;background:0;font:inherit;color:var(--f)}` +
  `.t,.v{display:inline-flex;align-items:center;justify-content:center;color:#fff}` +
  `.t{width:20px;height:20px;border-radius:5px;cursor:pointer;opacity:.92;background:linear-gradient(160deg,#3f7dff,#1748b8);box-shadow:0 2px 6px -2px #1748b880}` +
  `.t:hover{opacity:1}svg{fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}.t svg{width:12px;height:12px}.v svg{width:13px;height:13px}` +
  `.t.k,.v.k{background:var(--i);color:var(--f3);border:1px solid var(--l);box-shadow:none}` +
  `.m{display:block;background:var(--s);border:1px solid var(--l);border-radius:10px;box-shadow:var(--sh);padding:4px;overflow-y:auto}` +
  `.r,.c{display:flex;align-items:center;gap:9px}.c{padding:6px 8px}` +
  `.r{width:100%;min-height:38px;padding:5px 8px;border:0;border-radius:7px;background:0;color:var(--f);text-align:left;cursor:pointer;font:inherit}` +
  `.r:hover{background:var(--h)}.r.a{background:var(--as)}` +
  `.v{width:24px;height:24px;border-radius:6px;flex-shrink:0;font-size:11px;font-weight:600}` +
  `.x{min-width:0;flex:1;display:flex;flex-direction:column}` +
  `.n,.u{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.n{font-weight:500}.u{font-size:11.5px;color:var(--f2)}` +
  `.b{flex-shrink:0;font-size:10px;font-weight:600;padding:2px 5px;border-radius:4px;background:var(--as);color:var(--a)}` +
  `.e{margin:0 0 4px;padding:6px 8px;border-radius:6px;background:var(--ds);color:var(--d);font-size:11.5px}`;

export interface OverlayViewCallbacks {
  onTriggerClick(event: MouseEvent): void;
  onSelectMatch(match: MatchSummary, event: MouseEvent): void;
}

export interface OverlayView {
  showTrigger(pos: TriggerPosition, mode: "unlocked" | "locked", menuOpen: boolean): void;
  hideTrigger(): void;
  showMatches(matches: MatchSummary[], activeIndex: number, errorMessage: string | null): void;
  showLocked(): void;
  setMenuPos(pos: MenuPosition): void;
  menuHeight(): number;
  setActive(activeIndex: number): void;
  hideMenu(): void;
  isVisible(): boolean;
  contains(event: Event): boolean;
  destroy(): void;
}

function stopMouseDown(event: MouseEvent): void {
  event.preventDefault();
}

function setAttrs(el: Element, attrs: Record<string, string>): void {
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
}

function createShieldSvg(doc: Document): SVGElement {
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

function avatarGradient(name: string): string {
  let h = 2166136261;
  const s = name.toLowerCase();
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  const pair = PALETTES[(h >>> 0) % PALETTES.length]!;
  return `linear-gradient(180deg,#${pair.slice(0, 6)},#${pair.slice(6)})`;
}

function toggleLayer(el: HTMLElement, show: boolean): void {
  if (show) {
    if (!el.hidden) return;
    el.hidden = false;
    try {
      el.showPopover?.();
    } catch {
      el.removeAttribute("popover");
    }
  } else if (!el.hidden) {
    try {
      el.hidePopover?.();
    } catch {}
    el.hidden = true;
  }
}

export function createOverlayView(doc: Document, callbacks: OverlayViewCallbacks): OverlayView {
  let host: HTMLElement | null = null;
  let trigger: HTMLButtonElement | null = null;
  let menu: HTMLDivElement | null = null;
  let rows: HTMLButtonElement[] = [];
  let renderedMatches: MatchSummary[] = [];

  const make = <K extends keyof HTMLElementTagNameMap>(
    tag: K,
    cls: string,
    text?: string,
    attrs?: Record<string, string>,
  ): HTMLElementTagNameMap[K] => {
    const el = doc.createElement(tag);
    el.className = cls;
    if (text !== undefined) el.textContent = text;
    if (attrs) setAttrs(el, attrs);
    return el;
  };

  function ensureMounted(): void {
    if (host?.isConnected && trigger && menu) return;

    const h = doc.createElement(HOST_TAG);
    h.setAttribute("style", HOST_STYLE);
    const root = h.attachShadow({ mode: "closed" });

    const style = doc.createElement("style");
    style.textContent = CSS;

    const btn = make("button", "p t", undefined, {
      type: "button",
      tabindex: "-1",
      popover: "manual",
      "aria-label": "GoVault autofill",
      "aria-haspopup": "listbox",
      "aria-expanded": "false",
    });
    btn.hidden = true;
    btn.append(createShieldSvg(doc));
    btn.addEventListener("mousedown", stopMouseDown);
    btn.addEventListener("click", callbacks.onTriggerClick);

    const box = make("div", "p m", undefined, {
      popover: "manual",
      role: "listbox",
      "aria-label": "Matching GoVault logins",
    });
    box.hidden = true;
    box.addEventListener("mousedown", stopMouseDown);
    box.addEventListener("click", (event) => {
      const target = (event.target as Element | null)?.closest?.("button.r") as
        | HTMLButtonElement
        | null;
      const match = target ? renderedMatches[rows.indexOf(target)] : undefined;
      if (match) callbacks.onSelectMatch(match, event);
    });

    root.append(style, btn, box);
    (doc.documentElement ?? doc.body)?.append(h);
    host = h;
    trigger = btn;
    menu = box;
  }

  function resetMenu(role: string, label: string, matches: MatchSummary[]): HTMLDivElement {
    ensureMounted();
    const box = menu!;
    setAttrs(box, { role, "aria-label": label });
    box.replaceChildren();
    rows = [];
    renderedMatches = matches;
    return box;
  }

  function setExpanded(open: boolean): void {
    trigger?.setAttribute("aria-expanded", String(open));
  }

  function openMenuLayer(): void {
    toggleLayer(menu!, true);
    setExpanded(true);
  }

  function makeText(title: string, sub?: string): HTMLSpanElement {
    const wrap = make("span", "x");
    wrap.append(make("span", "n", title));
    if (sub) wrap.append(make("span", "u", sub));
    return wrap;
  }

  function hideMenu(): void {
    if (menu) toggleLayer(menu, false);
    setExpanded(false);
  }

  function hideTrigger(): void {
    if (trigger) {
      setExpanded(false);
      toggleLayer(trigger, false);
    }
  }

  return {
    showTrigger(pos, mode, open) {
      ensureMounted();
      const btn = trigger!;
      btn.style.top = `${pos.top}px`;
      btn.style.left = `${pos.left}px`;
      btn.classList.toggle("k", mode === "locked");
      setAttrs(btn, {
        "aria-label": mode === "locked" ? "GoVault is locked" : "GoVault autofill",
        "aria-expanded": String(open),
      });
      toggleLayer(btn, true);
    },

    hideTrigger,

    showMatches(matches, activeIndex, errorMessage) {
      const box = resetMenu("listbox", "Matching GoVault logins", matches);
      if (errorMessage) box.append(make("div", "e", errorMessage, { role: "alert" }));

      for (let i = 0; i < matches.length; i++) {
        const match = matches[i]!;
        const active = i === activeIndex;
        const row = make("button", active ? "r a" : "r", undefined, {
          type: "button",
          tabindex: "-1",
          role: "option",
          "aria-selected": String(active),
        });

        const initial = match.name.match(/[A-Za-z0-9]/)?.[0]?.toUpperCase() ?? "•";
        const avatar = make("span", "v", initial, { "aria-hidden": "true" });
        avatar.style.background = avatarGradient(match.name);

        row.append(avatar, makeText(match.name, match.username));
        if (match.hasTotp) row.append(make("span", "b", "2FA"));

        rows.push(row);
        box.append(row);
      }
      openMenuLayer();
    },

    showLocked() {
      const box = resetMenu("status", "GoVault is locked", []);
      const card = make("div", "c");
      const icon = make("span", "v k", undefined, { "aria-hidden": "true" });
      icon.append(createShieldSvg(doc));
      card.append(icon, makeText("GoVault is locked", "Open the GoVault toolbar icon to unlock."));
      box.append(card);
      openMenuLayer();
    },

    setMenuPos(pos) {
      if (!menu) return;
      const s = menu.style;
      s.top = `${pos.top}px`;
      s.left = `${pos.left}px`;
      s.width = `${pos.width}px`;
      s.maxHeight = `${pos.maxHeight}px`;
    },

    menuHeight() {
      if (!menu) return 0;
      const h = menu.scrollHeight || menu.getBoundingClientRect().height;
      return h > 0 ? h : Math.max(48, rows.length * 38 + 8);
    },

    setActive(activeIndex) {
      for (let i = 0; i < rows.length; i++) {
        const row = rows[i]!;
        const active = i === activeIndex;
        row.classList.toggle("a", active);
        row.setAttribute("aria-selected", String(active));
        if (active) row.scrollIntoView?.({ block: "nearest" });
      }
    },

    hideMenu,

    isVisible: () => !!trigger && !trigger.hidden,

    contains(event) {
      return (
        !!host &&
        (event.target === host ||
          event.target === trigger ||
          event.target === menu ||
          !!event.composedPath?.().includes(host))
      );
    },

    destroy() {
      hideMenu();
      hideTrigger();
      host?.remove();
      host = trigger = menu = null;
      rows = [];
      renderedMatches = [];
    },
  };
}
