import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createInlineAutofillController,
  type InlineAutofillTransport,
} from "../src/autofill/inline-controller";
import type { MatchSummary } from "../src/core/backend/types";

const SAMPLE_MATCHES: MatchSummary[] = [
  {
    id: "m1",
    name: "Example Work",
    username: "alice@work.example",
    hasTotp: true,
    revision: "rev-1",
    reprompt: false,
  },
  {
    id: "m2",
    name: "Example Personal",
    username: "bob@home.example",
    hasTotp: false,
    revision: "rev-2",
    reprompt: false,
  },
];

function mockRect(el: Element, rect = { left: 100, top: 120, width: 260, height: 36 }) {
  vi.spyOn(el, "getBoundingClientRect").mockReturnValue({
    x: rect.left,
    y: rect.top,
    left: rect.left,
    top: rect.top,
    width: rect.width,
    height: rect.height,
    right: rect.left + rect.width,
    bottom: rect.top + rect.height,
    toJSON() {
      return this;
    },
  } as DOMRect);
}

function makeTrustedEvent<T extends Event>(event: T, trusted = true): T {
  Object.defineProperty(event, "isTrusted", { value: trusted, configurable: true });
  return event;
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

describe("inline autofill overlay controller", () => {
  let capturedShadowRoot: ShadowRoot | null = null;
  let capturedAttachMode: ShadowRootMode | null = null;
  let origAttachShadow: typeof Element.prototype.attachShadow;

  beforeEach(() => {
    document.body.innerHTML = "";
    document.querySelectorAll("govault-autofill-host").forEach((n) => n.remove());
    capturedShadowRoot = null;
    capturedAttachMode = null;

    Object.defineProperty(window, "innerWidth", { value: 1024, configurable: true });
    Object.defineProperty(window, "innerHeight", { value: 768, configurable: true });

    origAttachShadow = Element.prototype.attachShadow;
    vi.spyOn(Element.prototype, "attachShadow").mockImplementation(function (
      this: Element,
      init: ShadowRootInit,
    ) {
      capturedAttachMode = init.mode;
      const root = origAttachShadow.call(this, init);
      capturedShadowRoot = root;
      return root;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.querySelectorAll("govault-autofill-host").forEach((n) => n.remove());
  });

  it("performs zero IPC and creates zero Shadow DOM on non-login inputs", async () => {
    document.body.innerHTML = `
      <input id="search" type="search" name="q" />
      <input id="comment" type="text" name="comment" />
    `;
    const listMatches = vi.fn(async () => ({ ok: true as const, data: SAMPLE_MATCHES }));
    const fillItem = vi.fn();
    const transport: InlineAutofillTransport = { listMatches, fillItem };

    const controller = createInlineAutofillController(document, window, transport);

    const search = document.getElementById("search") as HTMLInputElement;
    const comment = document.getElementById("comment") as HTMLInputElement;
    search.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    comment.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    await flushMicrotasks();

    expect(listMatches).not.toHaveBeenCalled();
    expect(document.querySelector("govault-autofill-host")).toBeNull();
    controller.destroy();
  });

  it("never mutates host input, uses closed Shadow DOM + popover, enforces isTrusted, and fills targeted form", async () => {
    document.body.innerHTML = `
      <form id="login">
        <input id="u" type="email" name="email" class="site-input" style="padding-right: 4px" />
        <input id="p" type="password" name="password" />
      </form>
    `;
    const userInput = document.getElementById("u") as HTMLInputElement;
    const passInput = document.getElementById("p") as HTMLInputElement;
    mockRect(userInput);
    mockRect(passInput, { left: 100, top: 170, width: 260, height: 36 });

    const showPopoverSpy = vi.fn();
    const hidePopoverSpy = vi.fn();
    const origShow = (HTMLElement.prototype as { showPopover?: () => void }).showPopover;
    const origHide = (HTMLElement.prototype as { hidePopover?: () => void }).hidePopover;
    (HTMLElement.prototype as { showPopover?: () => void }).showPopover = showPopoverSpy;
    (HTMLElement.prototype as { hidePopover?: () => void }).hidePopover = hidePopoverSpy;

    try {
      const beforeSnapshot = {
        attrs: Array.from(userInput.attributes).map((a) => [a.name, a.value]),
        cssText: userInput.style.cssText,
        parent: userInput.parentElement,
        headCount: document.head.childElementCount,
      };

      const transport: InlineAutofillTransport = {
        listMatches: vi.fn(async () => ({ ok: true as const, data: SAMPLE_MATCHES })),
        fillItem: vi.fn(async () => ({
          ok: true as const,
          data: { username: "alice@work.example", password: "work-password" },
        })),
      };

      const controller = createInlineAutofillController(document, window, transport);

      userInput.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
      await flushMicrotasks();

      const host = document.querySelector("govault-autofill-host") as HTMLElement;
      expect(host).not.toBeNull();
      expect(host.parentElement).toBe(document.documentElement);
      expect(capturedAttachMode).toBe("closed");
      expect(host.shadowRoot).toBeNull();

      const trigger = capturedShadowRoot!.querySelector("button[popover='manual']") as HTMLButtonElement;
      const menu = capturedShadowRoot!.querySelector("div[popover='manual']") as HTMLDivElement;
      expect(trigger.hidden).toBe(false);
      expect(menu.hidden).toBe(true);
      expect(showPopoverSpy).toHaveBeenCalled();

      // mousedown calls preventDefault() so input focus is never stolen.
      const md = new MouseEvent("mousedown", { bubbles: true, cancelable: true });
      trigger.dispatchEvent(md);
      expect(md.defaultPrevented).toBe(true);

      // Untrusted click is ignored.
      trigger.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), false));
      expect(menu.hidden).toBe(true);

      // Trusted click opens menu.
      trigger.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), true));
      expect(menu.hidden).toBe(false);
      const rows = capturedShadowRoot!.querySelectorAll("button[role='option']");
      expect(rows).toHaveLength(2);

      // Untrusted row click does not call fillItem.
      rows[0]!.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), false));
      await flushMicrotasks();
      expect(transport.fillItem).not.toHaveBeenCalled();

      // Trusted row click calls fillItem and fills targeted form.
      rows[0]!.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), true));
      await flushMicrotasks();
      expect(transport.fillItem).toHaveBeenCalledWith("m1", "rev-1");
      expect(userInput.value).toBe("alice@work.example");
      expect(passInput.value).toBe("work-password");
      expect(menu.hidden).toBe(true);
      expect(trigger.hidden).toBe(true);
      expect(hidePopoverSpy).toHaveBeenCalled();

      // Host input attributes, inline styles, ancestry, and document.head are untouched.
      expect({
        attrs: Array.from(userInput.attributes).map((a) => [a.name, a.value]),
        cssText: userInput.style.cssText,
        parent: userInput.parentElement,
        headCount: document.head.childElementCount,
      }).toEqual(beforeSnapshot);

      controller.destroy();
    } finally {
      (HTMLElement.prototype as { showPopover?: () => void }).showPopover = origShow;
      (HTMLElement.prototype as { hidePopover?: () => void }).hidePopover = origHide;
    }
  });

  it("supports keyboard navigation (Alt+ArrowDown, ArrowDown, Enter, Escape) and live username filtering", async () => {
    document.body.innerHTML = `
      <form>
        <input id="u" type="email" name="email" />
        <input id="p" type="password" name="password" />
      </form>
    `;
    const userInput = document.getElementById("u") as HTMLInputElement;
    const passInput = document.getElementById("p") as HTMLInputElement;
    mockRect(userInput);
    mockRect(passInput, { left: 100, top: 170, width: 260, height: 36 });

    const transport: InlineAutofillTransport = {
      listMatches: vi.fn(async () => ({ ok: true as const, data: SAMPLE_MATCHES })),
      fillItem: vi.fn(async (id) => ({
        ok: true as const,
        data:
          id === "m2"
            ? { username: "bob@home.example", password: "home-password" }
            : { username: "alice@work.example", password: "work-password" },
      })),
    };

    const controller = createInlineAutofillController(document, window, transport);
    userInput.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    await flushMicrotasks();

    const menu = capturedShadowRoot!.querySelector("div[popover='manual']") as HTMLDivElement;

    // Alt+ArrowDown opens menu.
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "ArrowDown", altKey: true, cancelable: true }), true),
    );
    expect(menu.hidden).toBe(false);

    // Typing on username filters matches; zero matches collapses menu.
    userInput.value = "bob";
    userInput.dispatchEvent(new Event("input", { bubbles: true }));
    expect(capturedShadowRoot!.querySelectorAll("button[role='option']")).toHaveLength(1);

    userInput.value = "zzz-no-match";
    userInput.dispatchEvent(new Event("input", { bubbles: true }));
    expect(menu.hidden).toBe(true);

    // Re-open with Alt+ArrowDown (clears to full list when input has no matches), move with ArrowDown, fill with Enter.
    userInput.value = "";
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "ArrowDown", altKey: true, cancelable: true }), true),
    );
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "ArrowDown", cancelable: true }), true),
    );

    // Untrusted Enter is ignored.
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "Enter", cancelable: true }), false),
    );
    await flushMicrotasks();
    expect(transport.fillItem).not.toHaveBeenCalled();

    // Escape closes menu.
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "Escape", cancelable: true }), true),
    );
    expect(menu.hidden).toBe(true);

    // Re-open, select second item, press trusted Enter.
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "ArrowDown", altKey: true, cancelable: true }), true),
    );
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "ArrowDown", cancelable: true }), true),
    );
    document.dispatchEvent(
      makeTrustedEvent(new KeyboardEvent("keydown", { key: "Enter", cancelable: true }), true),
    );
    await flushMicrotasks();

    expect(transport.fillItem).toHaveBeenCalledWith("m2", "rev-2");
    expect(userInput.value).toBe("bob@home.example");
    expect(passInput.value).toBe("home-password");

    controller.destroy();
  });

  it("shows muted locked icon only on strong login inputs and renders nothing when disabled", async () => {
    document.body.innerHTML = `
      <input id="weak-email" type="email" name="email" />
      <input id="strong-pw" type="password" autocomplete="current-password" />
    `;
    const weakEmail = document.getElementById("weak-email") as HTMLInputElement;
    const strongPw = document.getElementById("strong-pw") as HTMLInputElement;
    mockRect(weakEmail);
    mockRect(strongPw, { left: 100, top: 180, width: 260, height: 36 });

    const lockedTransport: InlineAutofillTransport = {
      listMatches: vi.fn(async () => ({
        ok: false as const,
        error: { code: "LOCKED", message: "Vault is locked." },
      })),
      fillItem: vi.fn(),
    };

    const controller = createInlineAutofillController(document, window, lockedTransport);

    // Weak email field renders nothing when locked.
    weakEmail.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    await flushMicrotasks();
    expect(document.querySelector("govault-autofill-host")).toBeNull();

    // Strong password field shows muted locked icon and compact locked card on click.
    strongPw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    await flushMicrotasks();

    const trigger = capturedShadowRoot!.querySelector("button[popover='manual']") as HTMLButtonElement;
    const menu = capturedShadowRoot!.querySelector("div[popover='manual']") as HTMLDivElement;
    expect(trigger.hidden).toBe(false);
    expect(trigger.getAttribute("aria-label")).toBe("GoVault is locked");

    trigger.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), true));
    expect(menu.hidden).toBe(false);
    expect(menu.textContent).toContain("GoVault is locked");
    expect(lockedTransport.fillItem).not.toHaveBeenCalled();

    controller.destroy();

    // Disabled setting suppresses everything even on strong password field.
    const disabledTransport: InlineAutofillTransport = {
      listMatches: vi.fn(async () => ({
        ok: false as const,
        error: { code: "INLINE_DISABLED", message: "Inline autofill is disabled." },
      })),
      fillItem: vi.fn(),
    };
    const disabledController = createInlineAutofillController(document, window, disabledTransport);
    strongPw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    await flushMicrotasks();
    expect(document.querySelector("govault-autofill-host")).toBeNull();
    disabledController.destroy();
  });

  it("disconnects ResizeObserver on focusout and invalidates cache on window blur", async () => {
    document.body.innerHTML = `<input id="pw" type="password" />`;
    const pw = document.getElementById("pw") as HTMLInputElement;
    mockRect(pw);

    const observeSpy = vi.fn();
    const disconnectSpy = vi.fn();
    const origRO = (window as Window & { ResizeObserver?: unknown }).ResizeObserver;
    (window as Window & { ResizeObserver?: unknown }).ResizeObserver = class {
      observe = observeSpy;
      disconnect = disconnectSpy;
      unobserve = vi.fn();
    };

    try {
      const listMatches = vi.fn(async () => ({ ok: true as const, data: SAMPLE_MATCHES }));
      const controller = createInlineAutofillController(document, window, {
        listMatches,
        fillItem: vi.fn(),
      });

      pw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
      await flushMicrotasks();
      expect(observeSpy).toHaveBeenCalledWith(pw);
      expect(listMatches).toHaveBeenCalledTimes(1);

      pw.dispatchEvent(new FocusEvent("focusout", { bubbles: true }));
      expect(disconnectSpy).toHaveBeenCalledTimes(1);

      // Refocusing within 3s reuses cache.
      pw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
      await flushMicrotasks();
      expect(listMatches).toHaveBeenCalledTimes(1);

      // Window blur clears cache so next focus re-fetches.
      window.dispatchEvent(new Event("blur"));
      pw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
      await flushMicrotasks();
      expect(listMatches).toHaveBeenCalledTimes(2);

      controller.destroy();
    } finally {
      (window as Window & { ResizeObserver?: unknown }).ResizeObserver = origRO;
    }
  });

  it("cancels overlay display when input blurs during in-flight listMatches", async () => {
    document.body.innerHTML = `<input id="pw" type="password" />`;
    const pw = document.getElementById("pw") as HTMLInputElement;
    mockRect(pw);

    let resolveMatches!: (res: { ok: true; data: MatchSummary[] }) => void;
    const listMatches = vi.fn(
      () =>
        new Promise<{ ok: true; data: MatchSummary[] }>((resolve) => {
          resolveMatches = resolve;
        }),
    );

    const controller = createInlineAutofillController(document, window, {
      listMatches,
      fillItem: vi.fn(),
    });

    pw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
    expect(listMatches).toHaveBeenCalledTimes(1);

    // Blur while IPC is still in flight.
    pw.dispatchEvent(new FocusEvent("focusout", { bubbles: true }));
    resolveMatches({ ok: true, data: SAMPLE_MATCHES });
    await flushMicrotasks();

    expect(document.querySelector("govault-autofill-host")).toBeNull();
    controller.destroy();
  });

  it("removes popover attribute to fall back cleanly when showPopover throws", async () => {
    document.body.innerHTML = `<input id="pw" type="password" />`;
    const pw = document.getElementById("pw") as HTMLInputElement;
    mockRect(pw);

    const origShow = (HTMLElement.prototype as { showPopover?: () => void }).showPopover;
    (HTMLElement.prototype as { showPopover?: () => void }).showPopover = () => {
      throw new Error("Popover unsupported");
    };

    try {
      const controller = createInlineAutofillController(document, window, {
        listMatches: vi.fn(async () => ({ ok: true as const, data: SAMPLE_MATCHES })),
        fillItem: vi.fn(),
      });

      pw.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
      await flushMicrotasks();

      const trigger = capturedShadowRoot!.querySelector("button") as HTMLButtonElement;
      const menu = capturedShadowRoot!.querySelector("div") as HTMLDivElement;
      expect(trigger.hidden).toBe(false);
      expect(trigger.hasAttribute("popover")).toBe(false);

      trigger.dispatchEvent(makeTrustedEvent(new MouseEvent("click", { bubbles: true }), true));
      expect(menu.hidden).toBe(false);
      expect(menu.hasAttribute("popover")).toBe(false);

      controller.destroy();
    } finally {
      (HTMLElement.prototype as { showPopover?: () => void }).showPopover = origShow;
    }
  });
});
