import { beforeEach, describe, expect, it, vi } from "vitest";
import { computeMenuPosition, computeTriggerPosition, TRIGGER_SIZE } from "../src/autofill/position";

function mockRect(el: Element, rect: { left: number; top: number; width: number; height: number }) {
  const domRect = {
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
  } as DOMRect;
  vi.spyOn(el, "getBoundingClientRect").mockReturnValue(domRect);
}

describe("inline overlay positioning", () => {
  beforeEach(() => {
    document.body.innerHTML = "";
    Object.defineProperty(window, "innerWidth", { value: 1024, configurable: true });
    Object.defineProperty(window, "innerHeight", { value: 768, configurable: true });
  });

  it("places trigger on right edge for LTR and left edge for RTL", () => {
    document.body.innerHTML = `
      <input id="ltr" type="password" style="border-right: 1px solid #ccc" />
      <input id="rtl" type="password" style="direction: rtl; border-left: 2px solid #ccc" />
    `;
    const ltr = document.getElementById("ltr") as HTMLInputElement;
    const rtl = document.getElementById("rtl") as HTMLInputElement;

    mockRect(ltr, { left: 100, top: 200, width: 240, height: 36 });
    mockRect(rtl, { left: 100, top: 260, width: 240, height: 36 });

    expect(computeTriggerPosition(ltr, window)).toEqual({
      top: 208,
      left: 340 - 1 - 6 - TRIGGER_SIZE,
    });
    expect(computeTriggerPosition(rtl, window)).toEqual({
      top: 268,
      left: 100 + 2 + 6,
    });
  });

  it("hides trigger on tiny or off-screen inputs", () => {
    document.body.innerHTML = `<input id="tiny" /><input id="offscreen" />`;
    const tiny = document.getElementById("tiny") as HTMLInputElement;
    const offscreen = document.getElementById("offscreen") as HTMLInputElement;

    mockRect(tiny, { left: 20, top: 20, width: 60, height: 32 });
    mockRect(offscreen, { left: 20, top: -60, width: 200, height: 32 });

    expect(computeTriggerPosition(tiny, window)).toBeNull();
    expect(computeTriggerPosition(offscreen, window)).toBeNull();
  });

  it("shifts trigger left of a right-edge password eye button without crossing midpoint", () => {
    document.body.innerHTML = `
      <div id="wrap">
        <input id="pw" type="password" />
        <button id="eye" type="button">Show</button>
      </div>
    `;
    const pw = document.getElementById("pw") as HTMLInputElement;
    const eye = document.getElementById("eye") as HTMLButtonElement;

    mockRect(pw, { left: 100, top: 100, width: 200, height: 36 });
    mockRect(eye, { left: 270, top: 106, width: 24, height: 24 });

    expect(computeTriggerPosition(pw, window)).toEqual({
      top: 108,
      left: 270 - TRIGGER_SIZE - 4,
    });

    // Huge obstacle close to midpoint must clamp at horizontal midpoint (100 + 200/2 = 200).
    mockRect(eye, { left: 215, top: 106, width: 80, height: 24 });
    expect(computeTriggerPosition(pw, window)).toEqual({
      top: 108,
      left: 200,
    });
  });

  it("flips menu above input when space below is tight and clamps horizontally", () => {
    document.body.innerHTML = `<input id="u" type="email" />`;
    const input = document.getElementById("u") as HTMLInputElement;

    // Near bottom-right edge of 1024x768 viewport.
    mockRect(input, { left: 900, top: 700, width: 200, height: 36 });
    const pos = computeMenuPosition(input, 160, window);
    expect(pos).not.toBeNull();
    expect(pos!.placement).toBe("above");
    expect(pos!.width).toBe(260);
    expect(pos!.left).toBe(1024 - 260 - 8);
    expect(pos!.top).toBe(700 - 160 - 4);
  });
});
