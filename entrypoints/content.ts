import { applyCardFill, applyIdentityFill, applyLoginFill } from "../src/autofill/fill";
import {
  createInlineAutofillController,
  type InlineAutofillTransport,
} from "../src/autofill/inline-controller";
import {
  createSavePromptController,
  type SavePromptTransport,
} from "../src/autofill/save-prompt";
import type { CipherCard, CipherIdentity } from "../src/core/backend/types";
import type { SavePromptMetadata } from "../src/core/messaging/pending-save";

interface ApplyFillPayload {
  type: "content/apply-fill";
  expectedUrl: string;
  username: string;
  password: string;
}

interface ApplyCardFillPayload {
  type: "content/apply-card-fill";
  expectedUrl: string;
  card: CipherCard;
}

interface ApplyIdentityFillPayload {
  type: "content/apply-identity-fill";
  expectedUrl: string;
  identity: CipherIdentity;
}

interface ShowSavePromptPayload {
  type: "content/show-save-prompt";
  prompt: SavePromptMetadata;
}

function isApplyFillMessage(message: unknown): message is ApplyFillPayload {
  const m = message as Record<string, unknown> | null;
  return (
    typeof m === "object" &&
    m !== null &&
    m.type === "content/apply-fill" &&
    typeof m.expectedUrl === "string" &&
    typeof m.username === "string" &&
    typeof m.password === "string"
  );
}

function isApplyCardFillMessage(message: unknown): message is ApplyCardFillPayload {
  const m = message as Record<string, unknown> | null;
  return (
    typeof m === "object" &&
    m !== null &&
    m.type === "content/apply-card-fill" &&
    typeof m.expectedUrl === "string" &&
    typeof m.card === "object" &&
    m.card !== null
  );
}

function isApplyIdentityFillMessage(message: unknown): message is ApplyIdentityFillPayload {
  const m = message as Record<string, unknown> | null;
  return (
    typeof m === "object" &&
    m !== null &&
    m.type === "content/apply-identity-fill" &&
    typeof m.expectedUrl === "string" &&
    typeof m.identity === "object" &&
    m.identity !== null
  );
}

function isShowSavePromptMessage(message: unknown): message is ShowSavePromptPayload {
  const m = message as Record<string, unknown> | null;
  if (typeof m !== "object" || m === null || m.type !== "content/show-save-prompt") {
    return false;
  }
  const p = m.prompt as Record<string, unknown> | null;
  return (
    typeof p === "object" &&
    p !== null &&
    typeof p.promptId === "string" &&
    (p.mode === "create" || p.mode === "update") &&
    typeof p.host === "string" &&
    typeof p.username === "string" &&
    typeof p.itemName === "string"
  );
}

async function send<T>(payload: Record<string, unknown>): Promise<T> {
  const response = await browser.runtime.sendMessage(payload);
  return (
    response ?? {
      ok: false,
      error: { code: "NO_RESPONSE", message: "No response." },
    }
  ) as T;
}

const inlineTransport: InlineAutofillTransport = {
  listMatches: () => send({ type: "content/list-matches" }),
  fillItem: (id, revision) => send({ type: "content/fill-item", id, revision }),
};

const savePromptTransport: SavePromptTransport = {
  captureLogin: (username, password) =>
    send({ type: "content/capture-login", username, password }),
  confirmSave: (promptId) => send({ type: "content/confirm-pending-save", promptId }),
  dismissSave: (promptId) => send({ type: "content/dismiss-pending-save", promptId }),
};

export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  main() {
    const inlineController = createInlineAutofillController(document, window, inlineTransport);
    const savePromptController =
      window === window.top
        ? createSavePromptController(document, window, savePromptTransport)
        : null;

    browser.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (isApplyFillMessage(message)) {
        inlineController.dismiss();
        if (window.location.href !== message.expectedUrl) {
          sendResponse({ filled: false });
          return;
        }
        sendResponse(applyLoginFill(document, message));
        return;
      }
      if (isApplyCardFillMessage(message)) {
        inlineController.dismiss();
        if (window.location.href !== message.expectedUrl) {
          sendResponse({ filled: false, filledCount: 0 });
          return;
        }
        sendResponse(applyCardFill(document, message.card));
        return;
      }
      if (isApplyIdentityFillMessage(message)) {
        inlineController.dismiss();
        if (window.location.href !== message.expectedUrl) {
          sendResponse({ filled: false, filledCount: 0 });
          return;
        }
        sendResponse(applyIdentityFill(document, message.identity));
        return;
      }
      if (isShowSavePromptMessage(message)) {
        savePromptController?.showPrompt(message.prompt);
      }
    });
  },
});
