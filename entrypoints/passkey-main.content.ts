import { installPasskeyMainHook } from "../src/autofill/passkey-main-hook";

export default defineContentScript({
  matches: ["https://*/*", "http://localhost/*", "http://*.localhost/*"],
  runAt: "document_start",
  allFrames: false,
  world: "MAIN",
  main() {
    installPasskeyMainHook(window);
  },
});
