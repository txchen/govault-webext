import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "wxt";

export default defineConfig({
  manifestVersion: 3,
  modules: ["@wxt-dev/module-vue"],
  zip: {
    excludeSources: ["docs/**"],
  },
  vite: () => ({
    plugins: [
      tailwindcss(),
      {
        name: "govault-vue-chunk",
        outputOptions(output) {
          if (output.codeSplitting === false || output.inlineDynamicImports) {
            return;
          }
          return {
            ...output,
            manualChunks(id) {
              if (id.includes("/node_modules/vue/") || id.includes("/node_modules/@vue/")) {
                return "vue";
              }
            },
          };
        },
      },
    ],
  }),
  manifest: ({ browser, mode }) => ({
    name: "GoVault",
    description:
      "Fast, open-source password manager with autofill, TOTP, and passkeys for Bitwarden and Vaultwarden servers.",
    action: {
      default_icon: {
        16: "icon/16.png",
        32: "icon/32.png",
        48: "icon/48.png",
        128: "icon/128.png",
      },
    },
    permissions: [
      "storage",
      "tabs",
      "activeTab",
      "contextMenus",
      "alarms",
      "clipboardWrite",
      "idle",
      ...(browser !== "firefox" ? ["offscreen"] : []),
    ],
    host_permissions: ["http://*/*", "https://*/*"],
    optional_permissions: ["nativeMessaging"],
    commands: {
      _execute_action: {
        description: "Open GoVault popup",
      },
      autofill_login: {
        description: "Autofill matching login on the active tab",
      },
    },
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
    ...(browser === "firefox"
      ? {
          browser_specific_settings: {
            gecko: {
              id:
                mode === "development"
                  ? "browser-dev@govault.txchen.dev"
                  : "browser@govault.txchen.dev",
              strict_min_version: "128.0",
              data_collection_permissions: {
                required: ["none"],
              },
            },
          },
        }
      : {}),
  }),
});
