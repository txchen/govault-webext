import type { SavePromptMetadata } from "../core/messaging/pending-save";
import { classifyLoginInput, detectLoginFieldsForInput } from "./detect";
import { createSaveToastView, type SaveToastView } from "./save-toast";

const DEDUP_WINDOW_MS = 1500;
const MAX_CONTAINER_DEPTH = 5;

const EXCLUDED_BUTTON_RE =
  /\b(show|hide|reveal|toggle|clear|cancel|back|close|forgot|reset|copy|generate)\b/i;

export type CaptureLoginResult =
  | { ok: true; data: { prompt: SavePromptMetadata | null } }
  | { ok: false; error: { code: string; message: string } };

export type ConfirmSaveResult =
  | { ok: true; data: { saved: true } }
  | { ok: false; error: { code: string; message: string } };

export type DismissSaveResult =
  | { ok: true; data: { dismissed: boolean } }
  | { ok: false; error: { code: string; message: string } };

export interface SavePromptTransport {
  captureLogin(username: string, password: string): Promise<CaptureLoginResult>;
  confirmSave(promptId: string): Promise<ConfirmSaveResult>;
  dismissSave(promptId: string): Promise<DismissSaveResult>;
}

export interface SavePromptController {
  showPrompt(prompt: SavePromptMetadata): void;
  dismiss(): void;
  destroy(): void;
}

export interface SavePromptOptions {
  now?: () => number;
}

function findNonEmptyPasswordInContainer(container: ParentNode): HTMLInputElement | null {
  const candidates: HTMLInputElement[] = [];
  for (const input of container.querySelectorAll<HTMLInputElement>('input[type="password"]')) {
    if (input.value.length > 0 && classifyLoginInput(input)?.kind === "password") {
      candidates.push(input);
    }
  }
  if (candidates.length === 0) {
    return null;
  }
  if (candidates.length === 1) {
    return candidates[0]!;
  }
  const newPassword = candidates.find((input) =>
    (input.getAttribute("autocomplete") ?? "").toLowerCase().includes("new-password"),
  );
  return newPassword ?? candidates[candidates.length - 1]!;
}

function isExcludedButton(el: HTMLElement): boolean {
  if ((el as HTMLButtonElement).disabled) {
    return true;
  }
  const typeAttr = (el.getAttribute("type") ?? "").toLowerCase();
  if (typeAttr === "reset") {
    return true;
  }
  const label = [
    el.getAttribute("aria-label") ?? "",
    el.getAttribute("title") ?? "",
    el.textContent ?? "",
  ]
    .join(" ")
    .trim();
  return label.length > 0 && EXCLUDED_BUTTON_RE.test(label);
}

function findPasswordContainerForButton(
  button: HTMLElement,
  doc: Document,
): HTMLInputElement | null {
  const form =
    button instanceof HTMLButtonElement || button instanceof HTMLInputElement
      ? button.form
      : button.closest("form");
  if (form) {
    return findNonEmptyPasswordInContainer(form);
  }

  let current: HTMLElement | null = button.parentElement;
  for (let depth = 0; depth < MAX_CONTAINER_DEPTH && current; depth++) {
    if (current === doc.documentElement) {
      break;
    }
    const found = findNonEmptyPasswordInContainer(current);
    if (found) {
      return found;
    }
    if (current === doc.body) {
      break;
    }
    current = current.parentElement;
  }
  return null;
}

export function createSavePromptController(
  doc: Document,
  win: Window,
  transport: SavePromptTransport,
  options: SavePromptOptions = {},
): SavePromptController {
  const now = options.now ?? (() => Date.now());
  let toast: SaveToastView | null = null;
  let confirmInFlight = false;
  let lastCapture: { username: string; password: string; at: number } | null = null;
  let lastCaptureTimer: number | null = null;

  function clearLastCaptureTimer(): void {
    if (lastCaptureTimer !== null) {
      win.clearTimeout(lastCaptureTimer);
      lastCaptureTimer = null;
    }
  }

  function ensureToast(): SaveToastView {
    if (!toast) {
      toast = createSaveToastView(doc, win, {
        onConfirm: (prompt) => {
          void handleConfirm(prompt);
        },
        onDismiss: (prompt) => {
          void transport.dismissSave(prompt.promptId).catch(() => {});
        },
      });
    }
    return toast;
  }

  async function handleConfirm(prompt: SavePromptMetadata): Promise<void> {
    if (confirmInFlight) {
      return;
    }
    confirmInFlight = true;
    const view = ensureToast();
    view.setSaving(true);
    try {
      const response = await transport.confirmSave(prompt.promptId);
      if (response.ok) {
        view.showSaved(prompt.itemName);
      } else {
        view.showError(response.error.message || "Could not save login.");
      }
    } catch {
      view.showError("Could not save login.");
    } finally {
      confirmInFlight = false;
    }
  }

  function submitCredentials(passwordInput: HTMLInputElement): void {
    const password = passwordInput.value;
    if (password.length === 0) {
      return;
    }
    const fields = detectLoginFieldsForInput(doc, passwordInput);
    if (!fields) {
      return;
    }
    const username = fields.username?.value.trim() ?? "";

    const timestamp = now();
    if (
      lastCapture &&
      lastCapture.username === username &&
      lastCapture.password === password &&
      timestamp - lastCapture.at < DEDUP_WINDOW_MS
    ) {
      return;
    }
    lastCapture = { username, password, at: timestamp };
    clearLastCaptureTimer();
    lastCaptureTimer = win.setTimeout(() => {
      lastCapture = null;
      lastCaptureTimer = null;
    }, DEDUP_WINDOW_MS);

    void transport
      .captureLogin(username, password)
      .then((response) => {
        if (response.ok && response.data.prompt) {
          ensureToast().show(response.data.prompt);
        }
      })
      .catch(() => {});
  }

  function onSubmit(event: Event): void {
    if (!event.isTrusted) {
      return;
    }
    const target = event.target;
    if (!(target instanceof HTMLFormElement)) {
      return;
    }
    const passwordInput = findNonEmptyPasswordInContainer(target);
    if (passwordInput) {
      submitCredentials(passwordInput);
    }
  }

  function onClick(event: Event): void {
    if (!event.isTrusted) {
      return;
    }
    const target = event.target as Element | null;
    const button = target?.closest?.(
      'button, input[type="submit"], input[type="button"], [role="button"]',
    ) as HTMLElement | null;
    if (!button || isExcludedButton(button)) {
      return;
    }
    const passwordInput = findPasswordContainerForButton(button, doc);
    if (passwordInput) {
      submitCredentials(passwordInput);
    }
  }

  doc.addEventListener("submit", onSubmit, true);
  doc.addEventListener("click", onClick, true);

  return {
    showPrompt(prompt) {
      ensureToast().show(prompt);
    },

    dismiss() {
      toast?.hide();
    },

    destroy() {
      doc.removeEventListener("submit", onSubmit, true);
      doc.removeEventListener("click", onClick, true);
      clearLastCaptureTimer();
      lastCapture = null;
      toast?.destroy();
      toast = null;
    },
  };
}
