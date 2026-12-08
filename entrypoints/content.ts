import { applyLoginFill } from "../src/autofill/fill";

interface ApplyFillPayload {
  type: "content/apply-fill";
  username: string;
  password: string;
}

function isApplyFillMessage(message: unknown): message is ApplyFillPayload {
  return (
    typeof message === "object" &&
    message !== null &&
    (message as Record<string, unknown>).type === "content/apply-fill" &&
    typeof (message as Record<string, unknown>).username === "string" &&
    typeof (message as Record<string, unknown>).password === "string"
  );
}

export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  main() {
    browser.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (!isApplyFillMessage(message)) {
        return;
      }
      sendResponse(
        applyLoginFill(document, {
          username: message.username,
          password: message.password,
        }),
      );
    });
  },
});
