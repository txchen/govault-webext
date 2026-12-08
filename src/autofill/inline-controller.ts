import type { LoginSecret, MatchSummary } from "../core/backend/types";
import { classifyLoginInput } from "./detect";
import { applyLoginFill } from "./fill";
import { createOverlayView, type OverlayView } from "./overlay-view";
import { computeMenuPosition, computeTriggerPosition } from "./position";

const CACHE_TTL_MS = 3000;

export type InlineListMatchesResult =
  | { ok: true; data: MatchSummary[] }
  | { ok: false; error: { code: string; message: string } };

export type InlineFillItemResult =
  | { ok: true; data: LoginSecret }
  | { ok: false; error: { code: string; message: string } };

export interface InlineAutofillTransport {
  listMatches(): Promise<InlineListMatchesResult>;
  fillItem(id: string, revision: string): Promise<InlineFillItemResult>;
}

export interface InlineAutofillController {
  dismiss(): void;
  destroy(): void;
}

function filterMatches(matches: MatchSummary[], rawQuery: string): MatchSummary[] {
  const q = rawQuery.trim().toLowerCase();
  return q
    ? matches.filter((m) => m.name.toLowerCase().includes(q) || m.username.toLowerCase().includes(q))
    : matches;
}

function listen(
  target: EventTarget,
  type: string,
  handler: EventListener,
  options?: boolean | AddEventListenerOptions,
): () => void {
  target.addEventListener(type, handler, options);
  return () => target.removeEventListener(type, handler, options);
}

export function createInlineAutofillController(
  doc: Document,
  win: Window,
  transport: InlineAutofillTransport,
): InlineAutofillController {
  let view: OverlayView | null = null;
  let activeInput: HTMLInputElement | null = null;
  let activeKind: "username" | "password" | null = null;
  let activeStrong = false;
  let vaultState: "unlocked" | "locked" | "hidden" = "hidden";
  let allMatches: MatchSummary[] = [];
  let filteredMatches: MatchSummary[] = [];
  let activeIndex = 0;
  let menuOpen = false;
  let errorMessage: string | null = null;
  let requestSeq = 0;
  let fillInFlight = false;

  let lastFetch: { href: string; at: number; result: InlineListMatchesResult } | null = null;
  let cacheCleanups: Array<() => void> = [];
  let activeCleanups: Array<() => void> = [];
  let rafId: number | null = null;

  function ensureView(): OverlayView {
    if (!view) {
      view = createOverlayView(doc, {
        onTriggerClick: handleTriggerClick,
        onSelectMatch: (match, event) => {
          void handleFillMatch(match, event);
        },
      });
    }
    return view;
  }

  function clearCache(): void {
    lastFetch = null;
    for (const off of cacheCleanups) off();
    cacheCleanups = [];
  }

  function attachCacheListeners(): void {
    if (cacheCleanups.length > 0) return;
    const onHide = () => {
      clearCache();
      hideAll();
    };
    cacheCleanups = [
      listen(win, "blur", onHide),
      listen(doc, "visibilitychange", () => {
        if (doc.visibilityState === "hidden") onHide();
      }),
    ];
  }

  function detachActiveListeners(): void {
    if (rafId !== null) {
      win.cancelAnimationFrame(rafId);
      rafId = null;
    }
    for (const off of activeCleanups) off();
    activeCleanups = [];
  }

  function attachActiveListeners(input: HTMLInputElement): void {
    detachActiveListeners();

    const RO = (win as Window & { ResizeObserver?: typeof ResizeObserver }).ResizeObserver;
    if (typeof RO === "function") {
      const ro = new RO(scheduleReposition);
      ro.observe(input);
      activeCleanups.push(() => ro.disconnect());
    }

    const passive = { passive: true };
    const capturePassive = { capture: true, passive: true };
    activeCleanups.push(
      listen(win, "scroll", scheduleReposition, capturePassive),
      listen(win, "resize", scheduleReposition, passive),
      listen(doc, "keydown", onKeyDown as EventListener, true),
      listen(doc, "pointerdown", onPointerDown as EventListener, true),
      listen(input, "input", onInput),
      listen(input, "focusout", hideAll),
    );
    if (win.visualViewport) {
      activeCleanups.push(
        listen(win.visualViewport, "scroll", scheduleReposition, passive),
        listen(win.visualViewport, "resize", scheduleReposition, passive),
      );
    }
    if (input.form) {
      activeCleanups.push(listen(input.form, "submit", hideAll, true));
    }
  }

  function hideAll(): void {
    requestSeq++;
    menuOpen = false;
    errorMessage = null;
    vaultState = "hidden";
    view?.hideMenu();
    view?.hideTrigger();
    detachActiveListeners();
    activeInput = null;
    activeKind = null;
    activeStrong = false;
  }

  function closeMenu(): void {
    if (!menuOpen) return;
    menuOpen = false;
    errorMessage = null;
    view?.hideMenu();
  }

  function positionMenu(): void {
    if (!activeInput || !view) return;
    const pos = computeMenuPosition(activeInput, view.menuHeight(), win);
    if (!pos) {
      hideAll();
      return;
    }
    view.setMenuPos(pos);
  }

  function repositionNow(): void {
    rafId = null;
    if (!activeInput || vaultState === "hidden") return;
    const pos = computeTriggerPosition(activeInput, win);
    if (!pos) {
      hideAll();
      return;
    }
    ensureView().showTrigger(pos, vaultState, menuOpen);
    if (menuOpen) positionMenu();
  }

  function scheduleReposition(): void {
    if (rafId !== null || !activeInput || vaultState === "hidden") return;
    rafId = win.requestAnimationFrame(repositionNow);
  }

  function openMenu(): void {
    if (!activeInput || vaultState === "hidden") return;
    const v = ensureView();
    if (vaultState === "locked") {
      v.showLocked();
      menuOpen = true;
      positionMenu();
      return;
    }
    const matches =
      activeKind === "username" ? filterMatches(allMatches, activeInput.value) : allMatches;
    filteredMatches = matches.length > 0 ? matches : allMatches;
    if (filteredMatches.length === 0) return;
    activeIndex = 0;
    errorMessage = null;
    v.showMatches(filteredMatches, activeIndex, null);
    menuOpen = true;
    positionMenu();
  }

  function handleTriggerClick(event: MouseEvent): void {
    if (!event.isTrusted || !activeInput || vaultState === "hidden") return;
    if (menuOpen) {
      closeMenu();
    } else {
      openMenu();
    }
  }

  async function fetchMatches(seq: number, force: boolean): Promise<InlineListMatchesResult | null> {
    const href = win.location.href;
    if (!force && lastFetch && lastFetch.href === href && Date.now() - lastFetch.at < CACHE_TTL_MS) {
      return lastFetch.result;
    }
    let result: InlineListMatchesResult;
    try {
      result = await transport.listMatches();
    } catch {
      return null;
    }
    if (seq !== requestSeq) return null;
    lastFetch = { href, at: Date.now(), result };
    attachCacheListeners();
    return result;
  }

  function applyMatchListResult(
    input: HTMLInputElement,
    result: InlineListMatchesResult,
    reopen: boolean,
  ): void {
    const unlocked = result.ok && result.data.length > 0;
    const locked = !result.ok && result.error.code === "LOCKED" && activeStrong;
    const pos = input.isConnected && (unlocked || locked) ? computeTriggerPosition(input, win) : null;
    if (!pos) {
      hideAll();
      return;
    }
    allMatches = filteredMatches = unlocked ? result.data : [];
    vaultState = unlocked ? "unlocked" : "locked";
    ensureView().showTrigger(pos, vaultState, false);
    attachActiveListeners(input);
    if (reopen) openMenu();
  }

  function showFillError(msg: string): void {
    errorMessage = msg;
    if (menuOpen && view) {
      view.showMatches(filteredMatches, activeIndex, errorMessage);
      positionMenu();
    }
  }

  async function handleFillMatch(match: MatchSummary, event: Event): Promise<void> {
    if (!event.isTrusted || !activeInput || fillInFlight) return;
    const target = activeInput;
    const seq = requestSeq;
    fillInFlight = true;

    try {
      const res = await transport.fillItem(match.id, match.revision);
      if (seq !== requestSeq || activeInput !== target) return;

      if (!res.ok) {
        if (res.error.code === "LOCKED" || res.error.code === "REVISION_MISMATCH") {
          clearCache();
          const refreshed = await fetchMatches(seq, true);
          if (refreshed && seq === requestSeq && activeInput === target) {
            applyMatchListResult(target, refreshed, true);
          }
          return;
        }
        showFillError(res.error.message || "Could not fill login.");
        return;
      }

      hideAll();
      applyLoginFill(doc, res.data, target);
    } catch {
      if (seq === requestSeq && activeInput === target) {
        showFillError("Could not fill login.");
      }
    } finally {
      fillInFlight = false;
    }
  }

  function onPointerDown(event: PointerEvent): void {
    if (event.target === activeInput || view?.contains(event)) return;
    closeMenu();
  }

  function onInput(): void {
    if (!menuOpen || !activeInput) return;
    if (activeKind === "password") {
      closeMenu();
      return;
    }
    if (vaultState !== "unlocked") return;
    const next = filterMatches(allMatches, activeInput.value);
    if (next.length === 0) {
      closeMenu();
      return;
    }
    filteredMatches = next;
    activeIndex = Math.min(activeIndex, filteredMatches.length - 1);
    ensureView().showMatches(filteredMatches, activeIndex, errorMessage);
    positionMenu();
  }

  function onKeyDown(event: KeyboardEvent): void {
    if (!activeInput || vaultState === "hidden") return;
    const key = event.key;

    if (!menuOpen) {
      if (event.altKey && !event.ctrlKey && !event.metaKey && key === "ArrowDown" && event.isTrusted) {
        event.preventDefault();
        openMenu();
      }
      return;
    }

    if (key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeMenu();
      return;
    }
    if (key === "Tab") {
      closeMenu();
      return;
    }
    if (vaultState !== "unlocked" || filteredMatches.length === 0) return;

    if (key === "ArrowDown" || key === "ArrowUp") {
      event.preventDefault();
      activeIndex = (activeIndex + (key === "ArrowDown" ? 1 : -1) + filteredMatches.length) % filteredMatches.length;
      view?.setActive(activeIndex);
      return;
    }

    if (key === "Enter" && event.isTrusted) {
      const selected = filteredMatches[activeIndex];
      if (selected) {
        event.preventDefault();
        event.stopPropagation();
        void handleFillMatch(selected, event);
      }
    }
  }

  function onFocusIn(event: FocusEvent): void {
    const info = classifyLoginInput(event.target);
    if (!info) {
      if (activeInput) hideAll();
      return;
    }

    const input = event.target as HTMLInputElement;
    if (input === activeInput && view?.isVisible()) {
      scheduleReposition();
      return;
    }

    hideAll();
    activeInput = input;
    activeKind = info.kind;
    activeStrong = info.strong;
    activeIndex = 0;
    activeCleanups.push(listen(input, "focusout", hideAll));

    const seq = ++requestSeq;
    void fetchMatches(seq, false).then((result) => {
      if (result && seq === requestSeq && activeInput === input) {
        applyMatchListResult(input, result, false);
      }
    });
  }

  const offFocusIn = listen(doc, "focusin", onFocusIn as EventListener, true);

  return {
    dismiss: hideAll,
    destroy() {
      offFocusIn();
      clearCache();
      hideAll();
      view?.destroy();
      view = null;
    },
  };
}
