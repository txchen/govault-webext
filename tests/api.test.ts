import { describe, expect, it } from "vitest";
import {
  ApiClient,
  ApiError,
  BITWARDEN_CLIENT_VERSION,
  DeviceType,
  EU_CLOUD_ENDPOINTS,
  TwoFactorProvider,
  US_CLOUD_ENDPOINTS,
  resolveEndpoints,
  type FetchLike,
} from "../src/core/api";
import { KdfType } from "../src/core/crypto";

interface RecordedRequest {
  url: string;
  method: string;
  headers: Headers;
  body: string | undefined;
  redirect: RequestRedirect | undefined;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function createMockFetch(
  handler: (req: RecordedRequest, callIndex: number) => Response | Promise<Response>,
): { fetch: FetchLike; requests: RecordedRequest[] } {
  const requests: RecordedRequest[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const req: RecordedRequest = {
      url,
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
      body: typeof init?.body === "string" ? init.body : undefined,
      redirect: init?.redirect,
    };
    requests.push(req);
    return handler(req, requests.length - 1);
  };
  return { fetch, requests };
}

describe("resolveEndpoints", () => {
  it("resolves Bitwarden Cloud US and EU presets and hostnames", () => {
    expect(resolveEndpoints()).toEqual(US_CLOUD_ENDPOINTS);
    expect(resolveEndpoints("")).toEqual(US_CLOUD_ENDPOINTS);
    expect(resolveEndpoints("us")).toEqual(US_CLOUD_ENDPOINTS);
    expect(resolveEndpoints("bitwarden.com")).toEqual(US_CLOUD_ENDPOINTS);
    expect(resolveEndpoints("https://vault.bitwarden.com/")).toEqual(US_CLOUD_ENDPOINTS);
    expect(resolveEndpoints({ preset: "us" })).toEqual(US_CLOUD_ENDPOINTS);

    expect(resolveEndpoints("eu")).toEqual(EU_CLOUD_ENDPOINTS);
    expect(resolveEndpoints("bitwarden.eu")).toEqual(EU_CLOUD_ENDPOINTS);
    expect(resolveEndpoints("https://vault.bitwarden.eu/")).toEqual(EU_CLOUD_ENDPOINTS);
    expect(resolveEndpoints({ preset: "eu" })).toEqual(EU_CLOUD_ENDPOINTS);
  });

  it("resolves self-hosted URLs and normalizes trailing slashes", () => {
    expect(resolveEndpoints("https://vault.example.com///")).toEqual({
      preset: "self-hosted",
      baseUrl: "https://vault.example.com",
      apiUrl: "https://vault.example.com/api",
      identityUrl: "https://vault.example.com/identity",
      webVaultUrl: "https://vault.example.com",
    });

    expect(resolveEndpoints("http://localhost:8080/bw/")).toEqual({
      preset: "self-hosted",
      baseUrl: "http://localhost:8080/bw",
      apiUrl: "http://localhost:8080/bw/api",
      identityUrl: "http://localhost:8080/bw/identity",
      webVaultUrl: "http://localhost:8080/bw",
    });

    expect(resolveEndpoints({ preset: "self-hosted", serverUrl: "vault.internal" })).toEqual({
      preset: "self-hosted",
      baseUrl: "https://vault.internal",
      apiUrl: "https://vault.internal/api",
      identityUrl: "https://vault.internal/identity",
      webVaultUrl: "https://vault.internal",
    });
  });

  it("rejects unsupported schemes, credentials, and query strings", () => {
    expect(() => resolveEndpoints("ftp://vault.example.com")).toThrow(/Unsupported server URL scheme/);
    expect(() => resolveEndpoints("javascript:alert(1)")).toThrow(/Unsupported server URL scheme/);
    expect(() => resolveEndpoints("https://user:pass@vault.example.com")).toThrow(/credentials/);
    expect(() => resolveEndpoints("https://vault.example.com?foo=bar")).toThrow(/query/);
    expect(() => resolveEndpoints({ preset: "self-hosted", serverUrl: "   " })).toThrow(/required/);
  });
});

describe("ApiClient", () => {
  it("sends cli client header on prelogin and validates returned KDF", async () => {
    const mock = createMockFetch(() =>
      jsonResponse({
        kdf: KdfType.Argon2id,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      }),
    );

    const client = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-123",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    const kdf = await client.prelogin("  Alice@Example.COM ");
    expect(kdf).toEqual({
      type: KdfType.Argon2id,
      iterations: 3,
      memory: 64,
      parallelism: 4,
    });

    const req = mock.requests[0]!;
    expect(req.url).toBe("https://identity.bitwarden.com/accounts/prelogin");
    expect(req.method).toBe("POST");
    expect(req.redirect).toBe("manual");
    expect(req.headers.get("Bitwarden-Client-Name")).toBe("cli");
    expect(req.headers.get("Bitwarden-Client-Version")).toBe(BITWARDEN_CLIENT_VERSION);
    expect(req.headers.get("Device-Type")).toBe("2");
    expect(JSON.parse(req.body!)).toEqual({ email: "alice@example.com" });
  });

  it("performs password login with browser headers and base64url Auth-Email", async () => {
    const mock = createMockFetch(() =>
      jsonResponse({
        access_token: "access-1",
        expires_in: 3600,
        token_type: "Bearer",
        refresh_token: "refresh-1",
        Key: "2.enc-key",
        Kdf: 0,
        KdfIterations: 600000,
      }),
    );

    const client = new ApiClient({
      endpoints: "https://vault.example.com",
      deviceIdentifier: "dev-ff-1",
      deviceName: "firefox",
      deviceType: DeviceType.FirefoxExtension,
      fetch: mock.fetch,
    });

    const result = await client.loginWithPassword({
      email: " User+Tag@Example.com ",
      masterPasswordHash: "hashed-pw",
    });

    expect(result.status).toBe("authenticated");
    if (result.status === "authenticated") {
      expect(result.token.access_token).toBe("access-1");
      expect(result.token.refresh_token).toBe("refresh-1");
      expect(result.token.Key).toBe("2.enc-key");
    }

    const req = mock.requests[0]!;
    expect(req.url).toBe("https://vault.example.com/identity/connect/token");
    expect(req.headers.get("Bitwarden-Client-Name")).toBe("browser");
    expect(req.headers.get("Bitwarden-Client-Version")).toBe(BITWARDEN_CLIENT_VERSION);
    expect(req.headers.get("Device-Type")).toBe("3");
    // base64url("user+tag@example.com") without padding
    expect(req.headers.get("Auth-Email")).toBe("dXNlcit0YWdAZXhhbXBsZS5jb20");

    const params = new URLSearchParams(req.body);
    expect(params.get("grant_type")).toBe("password");
    expect(params.get("username")).toBe("user+tag@example.com");
    expect(params.get("password")).toBe("hashed-pw");
    expect(params.get("scope")).toBe("api offline_access");
    expect(params.get("client_id")).toBe("browser");
    expect(params.get("deviceIdentifier")).toBe("dev-ff-1");
    expect(params.get("deviceName")).toBe("firefox");
    expect(params.get("deviceType")).toBe("3");
  });

  it("handles 2FA challenge and retries with TOTP or Email provider", async () => {
    const mock = createMockFetch((_req, index) => {
      if (index === 0) {
        return jsonResponse(
          {
            error: "invalid_grant",
            error_description: "Two factor required.",
            TwoFactorProviders: ["1", "0", "7"],
            TwoFactorProviders2: {
              "0": null,
              "1": { Email: "a***@example.com" },
              "7": {},
            },
          },
          400,
        );
      }
      return jsonResponse({
        access_token: "access-2fa",
        expires_in: 3600,
        token_type: "Bearer",
        refresh_token: "refresh-2fa",
        TwoFactorToken: "remember-tok",
      });
    });

    const client = new ApiClient({
      endpoints: "eu",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    const challengeResult = await client.loginWithPassword({
      email: "alice@example.com",
      masterPasswordHash: "hash",
    });

    expect(challengeResult.status).toBe("two_factor_required");
    if (challengeResult.status === "two_factor_required") {
      expect(challengeResult.challenge.providers).toEqual([
        TwoFactorProvider.Authenticator,
        TwoFactorProvider.Email,
        TwoFactorProvider.WebAuthn,
      ]);
      expect(challengeResult.challenge.supportedProviders).toEqual([
        TwoFactorProvider.Authenticator,
        TwoFactorProvider.Email,
      ]);
      expect(challengeResult.challenge.emailHint).toBe("a***@example.com");
    }

    const retryResult = await client.loginWithPassword({
      email: "alice@example.com",
      masterPasswordHash: "hash",
      twoFactor: {
        provider: TwoFactorProvider.Authenticator,
        token: "123 456",
        remember: true,
      },
    });

    expect(retryResult.status).toBe("authenticated");
    const retryParams = new URLSearchParams(mock.requests[1]!.body);
    expect(retryParams.get("twoFactorProvider")).toBe("0");
    expect(retryParams.get("twoFactorToken")).toBe("123456");
    expect(retryParams.get("twoFactorRemember")).toBe("1");
  });

  it("handles new-device verification OTP challenge, invalid OTP error, and successful retry", async () => {
    const mock = createMockFetch((_req, index) => {
      if (index === 0) {
        return jsonResponse(
          {
            error: "device_error",
            ErrorModel: { Message: "new device verification required" },
          },
          400,
        );
      }
      if (index === 1) {
        return jsonResponse(
          {
            error: "device_error",
            ErrorModel: { Message: "invalid new device otp" },
          },
          400,
        );
      }
      return jsonResponse({
        access_token: "access-nd",
        expires_in: 3600,
        token_type: "Bearer",
        refresh_token: "refresh-nd",
      });
    });

    const client = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-new",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    const first = await client.loginWithPassword({
      email: "alice@example.com",
      masterPasswordHash: "hash",
    });
    expect(first).toEqual({
      status: "new_device_required",
      message: "new device verification required",
    });

    await expect(
      client.loginWithPassword({
        email: "alice@example.com",
        masterPasswordHash: "hash",
        newDeviceOtp: "000000",
      }),
    ).rejects.toMatchObject({
      name: "ApiError",
      code: "INVALID_NEW_DEVICE_OTP",
    });

    const third = await client.loginWithPassword({
      email: "alice@example.com",
      masterPasswordHash: "hash",
      newDeviceOtp: "654 321",
    });
    expect(third.status).toBe("authenticated");
    const params = new URLSearchParams(mock.requests[2]!.body);
    expect(params.get("newDeviceOtp")).toBe("654321");
  });

  it("refreshes once on 401 and returns refreshed tokens on success", async () => {
    const mock = createMockFetch((req, index) => {
      if (index === 0) {
        expect(req.headers.get("Authorization")).toBe("Bearer expired-token");
        return jsonResponse({ message: "Unauthorized" }, 401);
      }
      if (index === 1) {
        expect(req.url).toBe("https://api.bitwarden.com".replace("api.", "identity.") + "/connect/token");
        const params = new URLSearchParams(req.body);
        expect(params.get("grant_type")).toBe("refresh_token");
        expect(params.get("refresh_token")).toBe("refresh-old");
        expect(params.get("client_id")).toBe("browser");
        return jsonResponse({
          access_token: "fresh-token",
          expires_in: 3600,
          token_type: "Bearer",
          refresh_token: "refresh-new",
        });
      }
      expect(req.headers.get("Authorization")).toBe("Bearer fresh-token");
      return new Response("1700000000000", { status: 200 });
    });

    const client = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    const result = await client.executeAuthenticated(
      { accessToken: "expired-token", refreshToken: "refresh-old" },
      (accessToken) => client.getRevisionDate(accessToken),
    );

    expect(result.data).toBe(new Date(1700000000000).toISOString());
    expect(result.refreshedToken?.access_token).toBe("fresh-token");
    expect(result.refreshedToken?.refresh_token).toBe("refresh-new");
    expect(mock.requests).toHaveLength(3);
  });

  it("fails with AUTH_EXPIRED when refresh fails or retry still returns 401 (no loop)", async () => {
    const failedRefreshMock = createMockFetch((_req, index) => {
      if (index === 0) {
        return jsonResponse({}, 401);
      }
      return jsonResponse({ error: "invalid_grant" }, 400);
    });

    const clientA = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: failedRefreshMock.fetch,
    });

    await expect(
      clientA.executeAuthenticated(
        { accessToken: "expired", refreshToken: "bad-refresh" },
        (token) => clientA.getRevisionDate(token),
      ),
    ).rejects.toMatchObject({ code: "AUTH_EXPIRED" });
    expect(failedRefreshMock.requests).toHaveLength(2);

    const double401Mock = createMockFetch((_req, index) => {
      if (index === 1) {
        return jsonResponse({
          access_token: "still-rejected",
          expires_in: 3600,
          token_type: "Bearer",
        });
      }
      return jsonResponse({}, 401);
    });

    const clientB = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: double401Mock.fetch,
    });

    await expect(
      clientB.executeAuthenticated(
        { accessToken: "expired", refreshToken: "refresh-ok" },
        (token) => clientB.getRevisionDate(token),
      ),
    ).rejects.toMatchObject({ code: "AUTH_EXPIRED" });
    expect(double401Mock.requests).toHaveLength(3);
  });

  it("rejects opaqueredirect and 3xx responses with clear error", async () => {
    const opaqueMock = createMockFetch(() => ({
      type: "opaqueredirect",
      status: 0,
      text: async () => "",
    }) as unknown as Response);

    const opaqueClient = new ApiClient({
      endpoints: "https://vault.example.com",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: opaqueMock.fetch,
    });

    try {
      await opaqueClient.prelogin("alice@example.com");
      expect.unreachable("Expected opaqueredirect to throw");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.code).toBe("REDIRECT_REFUSED");
      expect(apiErr.message).toMatch(/final server URL/i);
    }

    const redirectMock = createMockFetch(
      () => new Response(null, { status: 302, headers: { Location: "https://evil.example.com" } }),
    );
    const redirectClient = new ApiClient({
      endpoints: "https://vault.example.com",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: redirectMock.fetch,
    });

    await expect(redirectClient.sync("tok")).rejects.toMatchObject({
      code: "REDIRECT_REFUSED",
    });
  });

  it("parses revision-date (Unix ms, ISO string, null) and full sync payload losslessly", async () => {
    const syncPayload = {
      profile: {
        id: "user-1",
        email: "alice@example.com",
        key: "2.user-key",
        unknownProfileFlag: true,
      },
      folders: [{ id: "f-1", name: "2.folder-name", extraFolderField: 42 }],
      ciphers: [
        {
          id: "c-1",
          type: 1,
          name: "2.cipher-name",
          login: {
            username: "2.user",
            password: "2.pass",
            futureLoginField: "keep-me",
          },
          futureCipherField: { nested: [1, 2, 3] },
        },
      ],
      collections: [{ id: "col-1", organizationId: "org-1", name: "2.col" }],
      policies: [{ id: "pol-1", type: 16, enabled: true, data: { defaultUriMatch: 1 } }],
      domains: {
        equivalentDomains: [["example.com", "example.org"]],
        globalEquivalentDomains: [{ type: 0, domains: ["apple.com", "icloud.com"], excluded: false }],
      },
      futureTopLevel: "preserved",
    };

    const mock = createMockFetch((req, index) => {
      if (index === 0) {
        return new Response("1700000000000", { status: 200 });
      }
      if (index === 1) {
        return new Response('"2026-04-01T12:30:00.000Z"', { status: 200 });
      }
      if (index === 2) {
        return new Response("null", { status: 200 });
      }
      expect(req.url).toBe("https://vault.example.com/api/sync");
      expect(req.headers.get("Authorization")).toBe("Bearer access-ok");
      return jsonResponse(syncPayload);
    });

    const client = new ApiClient({
      endpoints: "https://vault.example.com",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    expect(await client.getRevisionDate("access-ok")).toBe(new Date(1700000000000).toISOString());
    expect(await client.getRevisionDate("access-ok")).toBe("2026-04-01T12:30:00.000Z");
    expect(await client.getRevisionDate("access-ok")).toBeNull();

    const synced = await client.sync("access-ok");
    expect(synced).toEqual(syncPayload);
  });

  it("throws HTTP_ERROR when 400 error contains empty or null TwoFactorProviders", async () => {
    const mock = createMockFetch((_req, index) =>
      jsonResponse(
        {
          error: "invalid_grant",
          error_description: "invalid_username_or_password",
          TwoFactorProviders: index === 0 ? null : [],
        },
        400,
      ),
    );

    const client = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    await expect(
      client.loginWithPassword({ email: "alice@example.com", masterPasswordHash: "wrong" }),
    ).rejects.toMatchObject({ code: "HTTP_ERROR", status: 400 });

    await expect(
      client.loginWithPassword({ email: "alice@example.com", masterPasswordHash: "wrong" }),
    ).rejects.toMatchObject({ code: "HTTP_ERROR", status: 400 });
  });

  it("invokes onRefreshed before retrying even when the retried operation fails, and throws AUTH_EXPIRED without refreshToken", async () => {
    const mock = createMockFetch((_req, index) => {
      if (index === 0) {
        return jsonResponse({}, 401);
      }
      if (index === 1) {
        return jsonResponse({
          access_token: "rotated-access",
          expires_in: 3600,
          token_type: "Bearer",
          refresh_token: "rotated-refresh",
        });
      }
      return jsonResponse({ message: "Service unavailable" }, 503);
    });

    const client = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    let persistedRefresh: string | undefined;
    await expect(
      client.executeAuthenticated(
        { accessToken: "expired", refreshToken: "old-refresh" },
        (token) => client.getRevisionDate(token),
        async (refreshed) => {
          persistedRefresh = refreshed.refresh_token;
        },
      ),
    ).rejects.toMatchObject({ code: "HTTP_ERROR", status: 503 });
    expect(persistedRefresh).toBe("rotated-refresh");

    const noRefreshMock = createMockFetch(() => jsonResponse({}, 401));
    const clientNoRefresh = new ApiClient({
      endpoints: "us",
      deviceIdentifier: "dev-1",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: noRefreshMock.fetch,
    });

    await expect(
      clientNoRefresh.executeAuthenticated({ accessToken: "expired" }, (token) =>
        clientNoRefresh.getRevisionDate(token),
      ),
    ).rejects.toMatchObject({ code: "AUTH_EXPIRED" });
    expect(noRefreshMock.requests).toHaveLength(1);
  });

  it("sends email 2FA request, resends new-device OTP with Device-Identifier, and rejects out-of-range revision date", async () => {
    const mock = createMockFetch((_req, index) => {
      if (index === 2) {
        return new Response("999999999999999999999", { status: 200 });
      }
      return new Response("", { status: 200 });
    });

    const client = new ApiClient({
      endpoints: "https://vault.example.com",
      deviceIdentifier: "dev-otp-9",
      deviceName: "chrome",
      deviceType: DeviceType.ChromeExtension,
      fetch: mock.fetch,
    });

    await client.sendEmailTwoFactor(" Alice@Example.com ", "hash-1");
    expect(mock.requests[0]!.url).toBe("https://vault.example.com/api/two-factor/send-email-login");
    expect(JSON.parse(mock.requests[0]!.body!)).toEqual({
      email: "alice@example.com",
      masterPasswordHash: "hash-1",
      deviceIdentifier: "dev-otp-9",
    });

    await client.resendNewDeviceOtp(" Alice@Example.com ", "hash-1");
    expect(mock.requests[1]!.url).toBe(
      "https://vault.example.com/api/accounts/resend-new-device-otp",
    );
    expect(mock.requests[1]!.headers.get("Device-Identifier")).toBe("dev-otp-9");
    expect(JSON.parse(mock.requests[1]!.body!)).toEqual({
      email: "alice@example.com",
      masterPasswordHash: "hash-1",
    });

    await expect(client.getRevisionDate("tok")).rejects.toMatchObject({
      code: "INVALID_RESPONSE",
    });
  });
});
