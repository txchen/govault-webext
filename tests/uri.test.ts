import { describe, expect, it } from "vitest";
import { CipherType, type CipherRecord } from "../src/core/crypto/cipher";
import {
  UriMatchMode,
  buildEquivalentDomainMap,
  extractBaseDomain,
  extractHost,
  filterMatchingCiphers,
  isFillableUrl,
  matchesUri,
  resolveDefaultUriMatchMode,
} from "../src/core/uri/match";

describe("URI matching", () => {
  it("supports all 6 match modes", () => {
    // 0: Base domain
    expect(
      matchesUri({ uri: "https://login.example.co.uk/a", match: UriMatchMode.BaseDomain }, "https://app.example.co.uk/b"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "https://example.co.uk", match: UriMatchMode.BaseDomain }, "https://other.co.uk"),
    ).toBe(false);

    // 1: Host (lowercase hostname + non-default port)
    expect(
      matchesUri({ uri: "https://APP.Example.com:443/login", match: UriMatchMode.Host }, "https://app.example.com/other"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "http://example.com:80", match: UriMatchMode.Host }, "http://example.com/path"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "https://example.com:8443", match: UriMatchMode.Host }, "https://example.com"),
    ).toBe(false);
    expect(
      matchesUri({ uri: "https://example.com:8443/a", match: UriMatchMode.Host }, "https://example.com:8443/b"),
    ).toBe(true);

    // 2: Starts with (case-sensitive)
    expect(
      matchesUri({ uri: "https://example.com/Admin", match: UriMatchMode.StartsWith }, "https://example.com/Admin/panel"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "https://example.com/Admin", match: UriMatchMode.StartsWith }, "https://example.com/admin/panel"),
    ).toBe(false);

    // 3: Exact
    expect(
      matchesUri({ uri: "https://example.com/login?next=1", match: UriMatchMode.Exact }, "https://example.com/login?next=1"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "https://example.com/login", match: UriMatchMode.Exact }, "https://example.com/login/"),
    ).toBe(false);

    // 4: RegExp (case-insensitive, invalid regex fails closed)
    expect(
      matchesUri({ uri: "^https://.*\\.example\\.com/login$", match: UriMatchMode.RegExp }, "https://APP.example.com/LOGIN"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "[unclosed-regex(", match: UriMatchMode.RegExp }, "https://example.com"),
    ).toBe(false);

    // 5: Never
    expect(
      matchesUri({ uri: "https://example.com", match: UriMatchMode.Never }, "https://example.com"),
    ).toBe(false);
  });

  it("handles IDN/Punycode, localhost, IPv4, and IPv6", () => {
    expect(extractBaseDomain("https://Bücher.example.com/")).toBe("example.com");
    expect(
      matchesUri({ uri: "https://bücher.example", match: UriMatchMode.Host }, "https://xn--bcher-kva.example/"),
    ).toBe(true);

    expect(extractBaseDomain("http://localhost:3000/app")).toBe("localhost");
    expect(extractHost("http://localhost:3000/app")).toBe("localhost:3000");
    expect(
      matchesUri({ uri: "http://localhost:3000", match: UriMatchMode.BaseDomain }, "http://localhost:8080"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "http://localhost:3000", match: UriMatchMode.Host }, "http://localhost:8080"),
    ).toBe(false);

    expect(extractBaseDomain("http://127.0.0.1:8080")).toBe("127.0.0.1");
    expect(
      matchesUri({ uri: "http://192.168.1.10/login", match: UriMatchMode.BaseDomain }, "http://192.168.1.10:8443"),
    ).toBe(true);

    expect(extractBaseDomain("http://[2001:db8::1]:8080/")).toBe("[2001:db8::1]");
    expect(
      matchesUri({ uri: "http://[::1]:3000", match: UriMatchMode.Host }, "http://[::1]:3000/home"),
    ).toBe(true);
    expect(
      matchesUri({ uri: "http://[::1]:3000", match: UriMatchMode.Host }, "http://[::1]:4000/home"),
    ).toBe(false);
  });

  it("excludes multi-tenant host script.google.com from google.com base domain matching", () => {
    expect(
      matchesUri({ uri: "https://accounts.google.com", match: UriMatchMode.BaseDomain }, "https://script.google.com/macros/s/123"),
    ).toBe(false);
    expect(
      matchesUri({ uri: "https://script.google.com", match: UriMatchMode.BaseDomain }, "https://mail.google.com"),
    ).toBe(false);
    expect(
      matchesUri({ uri: "https://script.google.com", match: UriMatchMode.Host }, "https://script.google.com/macros/s/123"),
    ).toBe(true);
  });

  it("matches user and global equivalent domains while skipping excluded and non-web entries", () => {
    const equivalentDomains = buildEquivalentDomainMap({
      equivalentDomains: [["example.com", "example.org"]],
      globalEquivalentDomains: [
        { type: 1, domains: ["apple.com", "icloud.com"], excluded: false },
        { type: 2, domains: ["live.com", "outlook.com"], excluded: true },
        {
          type: 3,
          domains: ["amazon.com", "androidapp://com.amazon.mShop.android.shopping"],
          excluded: false,
        },
      ],
    });

    expect(
      matchesUri(
        { uri: "https://example.com" },
        "https://sub.example.org/login",
        { equivalentDomains },
      ),
    ).toBe(true);
    expect(
      matchesUri(
        { uri: "https://apple.com" },
        "https://www.icloud.com",
        { equivalentDomains },
      ),
    ).toBe(true);
    expect(
      matchesUri(
        { uri: "https://live.com" },
        "https://outlook.com",
        { equivalentDomains },
      ),
    ).toBe(false);
    expect(equivalentDomains.has("amazon.com")).toBe(false);
    expect(extractBaseDomain("androidapp://com.amazon.mShop.android.shopping")).toBe("");
    expect(extractBaseDomain("iosapp://com.example.app")).toBe("");
  });

  it("applies org policy default match precedence over user default", () => {
    const activePolicy = resolveDefaultUriMatchMode({
      policies: [
        {
          id: "pol-1",
          organizationId: "org-1",
          type: 16,
          enabled: true,
          data: { uriMatchDetection: UriMatchMode.Host },
        },
      ],
      organizations: [{ id: "org-1", status: 2 }],
      userDefault: UriMatchMode.StartsWith,
    });
    expect(activePolicy).toBe(UriMatchMode.Host);

    // Disabled policy or disabled org falls back to user default.
    const userFallback = resolveDefaultUriMatchMode({
      policies: [
        {
          id: "pol-2",
          organizationId: "org-1",
          type: 16,
          enabled: false,
          data: { uriMatchDetection: UriMatchMode.Exact },
        },
        {
          id: "pol-3",
          organizationId: "org-disabled",
          type: 16,
          enabled: true,
          data: { uriMatchDetection: UriMatchMode.Exact },
        },
      ],
      organizations: [
        { id: "org-1", status: 2, enabled: true },
        { id: "org-disabled", status: 2, enabled: false },
      ],
      userDefault: UriMatchMode.StartsWith,
    });
    expect(userFallback).toBe(UriMatchMode.StartsWith);

    // Per-URI match overrides org policy / default match mode.
    expect(
      matchesUri(
        { uri: "https://a.example.com", match: UriMatchMode.BaseDomain },
        "https://b.example.com",
        { defaultMatchMode: UriMatchMode.Host },
      ),
    ).toBe(true);
  });

  it("filters out trashed, archived, non-login ciphers and non-fillable schemes", () => {
    for (const bad of [
      "data:text/html,hi",
      "about:blank",
      "file:///etc/passwd",
      "chrome://settings",
      "chrome-extension://abc/options.html",
      "moz-extension://abc/popup.html",
      "javascript:alert(1)",
      "androidapp://com.amazon.mShop.android.shopping",
      "iosapp://com.example.app",
    ]) {
      expect(isFillableUrl(bad)).toBe(false);
    }

    const ciphers: CipherRecord[] = [
      {
        id: "active-login",
        type: CipherType.Login,
        name: "Example",
        login: { username: "u", uris: [{ uri: "https://example.com" }] },
      },
      {
        id: "trashed-login",
        type: CipherType.Login,
        name: "Trashed",
        deletedDate: "2026-01-01T00:00:00Z",
        login: { username: "u", uris: [{ uri: "https://example.com" }] },
      },
      {
        id: "archived-login",
        type: CipherType.Login,
        name: "Archived",
        archivedDate: "2026-01-01T00:00:00Z",
        login: { username: "u", uris: [{ uri: "https://example.com" }] },
      },
      {
        id: "secure-note",
        type: CipherType.SecureNote,
        name: "Note",
      },
    ];

    const matched = filterMatchingCiphers(ciphers, "https://example.com/signin");
    expect(matched.map((c) => c.id)).toEqual(["active-login"]);
    expect(filterMatchingCiphers(ciphers, "chrome://extensions")).toEqual([]);
  });
});
