import { isStyleHidden } from "./detect";

export const TRIGGER_SIZE = 20;
export const MENU_MIN_WIDTH = 260;
export const MENU_MAX_WIDTH = 340;
export const MENU_MAX_HEIGHT = 248;

const OBSTACLE_RE = /^(BUTTON|A|LABEL|SVG)$/;
const SKIP_RE = /^(INPUT|SCRIPT|STYLE|GOVAULT-AUTOFILL-HOST)$/;

export interface TriggerPosition {
  top: number;
  left: number;
}

export interface MenuPosition {
  top: number;
  left: number;
  width: number;
  maxHeight: number;
  placement: "below" | "above";
}

export function getViewportSize(win: Window): { width: number; height: number } {
  const vv = win.visualViewport;
  return vv && vv.width > 0 && vv.height > 0
    ? { width: vv.width, height: vv.height }
    : { width: win.innerWidth || 0, height: win.innerHeight || 0 };
}

function getVisibleRect(
  input: HTMLInputElement,
  win: Window,
  minW: number,
  minH: number,
): { rect: DOMRect; vp: { width: number; height: number } } | null {
  if (!input.isConnected) return null;
  const rect = input.getBoundingClientRect();
  if (rect.width < minW || rect.height < minH) return null;
  const vp = getViewportSize(win);
  if (
    vp.width <= 0 ||
    vp.height <= 0 ||
    rect.bottom <= 0 ||
    rect.top >= vp.height ||
    rect.right <= 0 ||
    rect.left >= vp.width
  ) {
    return null;
  }
  return { rect, vp };
}

function isObstacle(el: Element, win: Window): boolean {
  if (SKIP_RE.test(el.tagName) || (el as HTMLElement).hidden || el.getAttribute("aria-hidden") === "true") {
    return false;
  }
  const style = win.getComputedStyle(el);
  if (isStyleHidden(style)) return false;
  return (
    OBSTACLE_RE.test(el.tagName) ||
    el.getAttribute("role") === "button" ||
    style.cursor === "pointer" ||
    el.querySelector("button,svg,img,[role='button']") !== null
  );
}

export function computeTriggerPosition(input: HTMLInputElement, win: Window): TriggerPosition | null {
  const visible = getVisibleRect(input, win, 80, 20);
  if (!visible) return null;
  const { rect } = visible;

  const style = win.getComputedStyle(input);
  const isRtl = style.direction === "rtl";
  const top = rect.top + (rect.height - TRIGGER_SIZE) / 2;
  const midpoint = rect.left + rect.width / 2;
  const border = parseFloat(isRtl ? style.borderLeftWidth : style.borderRightWidth) || 0;
  let left = isRtl ? rect.left + border + 6 : rect.right - border - 6 - TRIGGER_SIZE;
  const strip = rect.left + rect.width * (isRtl ? 0.45 : 0.55);
  let edge = isRtl ? -Infinity : Infinity;

  const parent = input.parentElement;
  const candidates: Element[] = [];
  if (parent) {
    for (const c of parent.children) if (c !== input) candidates.push(c);
    const grand = parent.parentElement;
    if (grand) {
      const pRect = parent.getBoundingClientRect();
      if (pRect.height > 0 && Math.abs(pRect.height - rect.height) <= 8) {
        for (const u of grand.children) if (u !== parent) candidates.push(u);
      }
    }
  }

  for (const el of candidates) {
    if (!isObstacle(el, win)) continue;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0 || r.width >= rect.width * 0.5 || r.bottom <= rect.top || r.top >= rect.bottom) {
      continue;
    }
    if (!isRtl) {
      if (r.left >= strip && r.left < rect.right) edge = Math.min(edge, r.left);
    } else if (r.right <= strip && r.right > rect.left) {
      edge = Math.max(edge, r.right);
    }
  }

  if (Number.isFinite(edge)) {
    left = isRtl
      ? Math.min(Math.max(left, edge + 4), midpoint - TRIGGER_SIZE)
      : Math.max(Math.min(left, edge - TRIGGER_SIZE - 4), midpoint);
  }

  return { top: Math.round(top), left: Math.round(left) };
}

export function computeMenuPosition(
  input: HTMLInputElement,
  menuHeight: number,
  win: Window,
): MenuPosition | null {
  const visible = getVisibleRect(input, win, 2, 2);
  if (!visible) return null;
  const { rect, vp } = visible;

  const width = Math.min(
    Math.max(120, vp.width - 16),
    Math.max(MENU_MIN_WIDTH, Math.min(MENU_MAX_WIDTH, Math.round(rect.width))),
  );
  const below = Math.max(0, vp.height - rect.bottom - 4);
  const above = Math.max(0, rect.top - 4);
  const desired = Math.min(MENU_MAX_HEIGHT, Math.max(46, Math.round(menuHeight)));
  const flip = below < desired + 8 && above > below;
  const maxHeight = Math.max(48, Math.min(MENU_MAX_HEIGHT, Math.floor((flip ? above : below) - 12)));
  const top = flip
    ? Math.max(8, rect.top - Math.min(desired, maxHeight) - 4)
    : Math.min(vp.height - 8, rect.bottom + 4);

  const isRtl = win.getComputedStyle(input).direction === "rtl";
  const rawLeft = isRtl ? rect.right - width : rect.left;
  const left = Math.max(8, Math.min(rawLeft, Math.max(8, vp.width - width - 8)));

  return {
    top: Math.round(top),
    left: Math.round(left),
    width: Math.round(width),
    maxHeight: Math.round(maxHeight),
    placement: flip ? "above" : "below",
  };
}
