import { applyLoginFill } from "../src/autofill/fill";
import {
  createInlineAutofillController,
  type InlineAutofillTransport,
} from "../src/autofill/inline-controller";

interface ApplyFillPayload {
  type: "content/apply-fill";
  username: string;
  password: string;
}

function isApplyFillMessage(message: unknown): message is ApplyFillPayload {
  const m = message as Record<string, unknown> | null;
  return (
    typeof m === "object" &&
    m !== null &&
    m.type === "content/apply-fill" &&
    typeof m.username === "string" &&
    typeof m.password === "string"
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

const transport: InlineAutofillTransport = {
  listMatches: () => send({ type: "content/list-matches" }),
  fillItem: (id, revision) => send({ type: "content/fill-item", id, revision }),
};

export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  main() {
    const inlineController = createInlineAutofillController(document, window, transport);

    browser.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (!isApplyFillMessage(message)) {
        return;
      }
      inlineController.dismiss();
      sendResponse(applyLoginFill(document, message));
    });
  },
});
