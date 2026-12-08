import { createPasskeyModalView, type PasskeyModalView } from "../src/autofill/passkey-modal";
import type { ContentRequest, MessageResponse, RequestResultMap } from "../src/core/messaging/protocol";
import type {
  PasskeyBridgeMessage,
  PasskeyMainCreatePayload,
  PasskeyMainGetPayload,
  PasskeyMainRequestPayload,
} from "../src/core/passkey/types";

const TAG = "__gvPasskey";

async function sendBg<T extends ContentRequest>(
  request: T,
): Promise<MessageResponse<RequestResultMap[T["type"]]>> {
  return (await browser.runtime.sendMessage(request)) as MessageResponse<
    RequestResultMap[T["type"]]
  >;
}

function postReply(
  kind: "ack" | "fallback" | "result" | "error",
  nonce: string,
  payload?: unknown,
): void {
  const msg: PasskeyBridgeMessage = {
    __gvPasskey: 1,
    dir: "isolated->main",
    kind,
    nonce,
    ...(payload !== undefined ? { payload } : {}),
  };
  window.postMessage(msg, window.location.origin);
}

export default defineContentScript({
  matches: ["https://*/*", "http://localhost/*", "http://*.localhost/*"],
  runAt: "document_start",
  allFrames: false,
  noScriptStartedPostMessage: true,
  main(ctx) {
    let activeNonce: string | null = null;
    let modal: PasskeyModalView | null = null;

    ctx.onInvalidated(() => {
      activeNonce = null;
      modal?.destroy();
      modal = null;
    });

    const getModal = (): PasskeyModalView => {
      if (!modal) {
        modal = createPasskeyModalView(document);
      }
      return modal;
    };

    const clearActive = (nonce: string): void => {
      if (activeNonce === nonce) {
        activeNonce = null;
        modal?.hide();
      }
    };

    async function handleCreate(nonce: string, req: PasskeyMainCreatePayload): Promise<void> {
      const prepared = await sendBg({
        type: "content/passkey-prepare-create",
        payload: {
          rpId: req.rpId,
          rpName: req.rpName,
          userName: req.userName,
          userDisplayName: req.userDisplayName,
          userHandle: req.userHandle,
          excludeCredentialIds: req.excludeCredentialIds,
          pubKeyCredParams: req.pubKeyCredParams,
        },
      });

      if (activeNonce !== nonce) {
        return;
      }

      if (!prepared || !prepared.ok || prepared.data.action === "fallback") {
        clearActive(nonce);
        postReply("fallback", nonce);
        return;
      }

      const promptData = prepared.data;
      const view = getModal();
      view.showSave({
        rpId: promptData.rpId,
        rpName: promptData.rpName,
        userName: req.userName,
        userDisplayName: req.userDisplayName,
        targets: promptData.targets,
        onSave: (targetCipherId, event) => {
          if (!event.isTrusted || activeNonce !== nonce) {
            return;
          }
          view.setBusy(true, "Saving...");
          void sendBg({
            type: "content/passkey-create",
            payload: {
              rpId: promptData.rpId,
              rpName: promptData.rpName,
              userName: req.userName,
              userDisplayName: req.userDisplayName,
              userHandle: req.userHandle,
              challenge: req.challenge,
              excludeCredentialIds: req.excludeCredentialIds,
              pubKeyCredParams: req.pubKeyCredParams,
              discoverable: req.discoverable,
              credProps: req.credProps,
              targetCipherId,
            },
          })
            .then((res) => {
              if (activeNonce !== nonce) {
                return;
              }
              if (res && res.ok) {
                clearActive(nonce);
                postReply("result", nonce, res.data);
              } else {
                view.showError(
                  res && !res.ok ? res.error.message : "Could not save passkey to server.",
                );
              }
            })
            .catch(() => {
              if (activeNonce === nonce) {
                view.showError("Could not reach GoVault background service.");
              }
            });
        },
        onFallback: () => {
          clearActive(nonce);
          postReply("fallback", nonce);
        },
        onCancel: () => {
          clearActive(nonce);
          postReply("error", nonce, {
            name: "NotAllowedError",
            message: "The operation was aborted by the user.",
          });
        },
      });
    }

    async function handleGet(nonce: string, req: PasskeyMainGetPayload): Promise<void> {
      const prepared = await sendBg({
        type: "content/passkey-prepare-get",
        payload: {
          rpId: req.rpId,
          allowCredentialIds: req.allowCredentialIds,
        },
      });

      if (activeNonce !== nonce) {
        return;
      }

      if (!prepared || !prepared.ok || prepared.data.action === "fallback") {
        clearActive(nonce);
        postReply("fallback", nonce);
        return;
      }

      const promptData = prepared.data;
      const view = getModal();
      view.showChooser({
        rpId: promptData.rpId,
        credentials: promptData.credentials,
        onSelect: (candidate, event) => {
          if (!event.isTrusted || candidate.reprompt || activeNonce !== nonce) {
            return;
          }
          view.setBusy(true, "Signing in...");
          void sendBg({
            type: "content/passkey-assert",
            payload: {
              rpId: promptData.rpId,
              challenge: req.challenge,
              cipherId: candidate.cipherId,
              credentialId: candidate.credentialId,
              allowCredentialIds: req.allowCredentialIds,
            },
          })
            .then((res) => {
              if (activeNonce !== nonce) {
                return;
              }
              if (res && res.ok) {
                clearActive(nonce);
                postReply("result", nonce, res.data);
              } else {
                view.showError(
                  res && !res.ok ? res.error.message : "Could not sign passkey assertion.",
                );
              }
            })
            .catch(() => {
              if (activeNonce === nonce) {
                view.showError("Could not reach GoVault background service.");
              }
            });
        },
        onFallback: () => {
          clearActive(nonce);
          postReply("fallback", nonce);
        },
        onCancel: () => {
          clearActive(nonce);
          postReply("error", nonce, {
            name: "NotAllowedError",
            message: "The operation was aborted by the user.",
          });
        },
      });
    }

    ctx.addEventListener(window, "message", (event: MessageEvent) => {
      if (event.source !== window || event.origin !== window.location.origin) {
        return;
      }
      const msg = event.data as PasskeyBridgeMessage | null;
      if (
        !msg ||
        typeof msg !== "object" ||
        msg[TAG] !== 1 ||
        msg.dir !== "main->isolated" ||
        typeof msg.nonce !== "string" ||
        !msg.nonce
      ) {
        return;
      }

      if (msg.kind === "abort") {
        clearActive(msg.nonce);
        return;
      }

      if (msg.kind !== "request") {
        return;
      }

      postReply("ack", msg.nonce);

      if (activeNonce !== null) {
        postReply("error", msg.nonce, {
          name: "InvalidStateError",
          message: "Another passkey request is already pending.",
        });
        return;
      }

      const payload = msg.payload as PasskeyMainRequestPayload | null;
      if (!payload || (payload.op !== "create" && payload.op !== "get")) {
        postReply("fallback", msg.nonce);
        return;
      }

      activeNonce = msg.nonce;
      const run =
        payload.op === "create"
          ? handleCreate(msg.nonce, payload)
          : handleGet(msg.nonce, payload);
      void run.catch(() => {
        if (activeNonce === msg.nonce) {
          clearActive(msg.nonce);
          postReply("fallback", msg.nonce);
        }
      });
    });
  },
});
