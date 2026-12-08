export type ServerPreset = "us" | "eu" | "self-hosted";

export interface ServerEndpoints {
  preset: ServerPreset;
  baseUrl: string;
  apiUrl: string;
  identityUrl: string;
  webVaultUrl: string;
}

export interface ServerEndpointInput {
  preset?: ServerPreset;
  serverUrl?: string;
}

export const US_CLOUD_ENDPOINTS: Readonly<ServerEndpoints> = Object.freeze({
  preset: "us",
  baseUrl: "https://bitwarden.com",
  apiUrl: "https://api.bitwarden.com",
  identityUrl: "https://identity.bitwarden.com",
  webVaultUrl: "https://vault.bitwarden.com",
});

export const EU_CLOUD_ENDPOINTS: Readonly<ServerEndpoints> = Object.freeze({
  preset: "eu",
  baseUrl: "https://bitwarden.eu",
  apiUrl: "https://api.bitwarden.eu",
  identityUrl: "https://identity.bitwarden.eu",
  webVaultUrl: "https://vault.bitwarden.eu",
});

const EXPLICIT_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const NON_PORT_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:\/|$))/;

function cloneEndpoints(endpoints: Readonly<ServerEndpoints>): ServerEndpoints {
  return { ...endpoints };
}

function normalizeSelfHostedUrl(raw: string): URL {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new Error("Server URL is required.");
  }

  let candidate = trimmed;
  if (!EXPLICIT_SCHEME_RE.test(trimmed)) {
    if (NON_PORT_SCHEME_RE.test(trimmed)) {
      throw new Error(`Unsupported server URL scheme: ${trimmed}`);
    }
    candidate = `https://${trimmed}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid server URL: ${raw}`);
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported server URL scheme: ${parsed.protocol}`);
  }
  if (!parsed.hostname) {
    throw new Error(`Invalid server URL: ${raw}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain credentials.");
  }
  if (parsed.search || parsed.hash || candidate.includes("?") || candidate.includes("#")) {
    throw new Error("Server URL must not contain query parameters or fragments.");
  }

  return parsed;
}

export function resolveEndpoints(input?: string | ServerEndpointInput): ServerEndpoints {
  if (input === undefined) {
    return cloneEndpoints(US_CLOUD_ENDPOINTS);
  }

  if (typeof input !== "string") {
    if (input.preset === "us") {
      return cloneEndpoints(US_CLOUD_ENDPOINTS);
    }
    if (input.preset === "eu") {
      return cloneEndpoints(EU_CLOUD_ENDPOINTS);
    }
    if (!input.serverUrl || !input.serverUrl.trim()) {
      throw new Error("Server URL is required for self-hosted servers.");
    }
    return resolveEndpoints(input.serverUrl);
  }

  const trimmed = input.trim();
  const lower = trimmed.toLowerCase();
  if (lower === "" || lower === "us" || lower === "null") {
    return cloneEndpoints(US_CLOUD_ENDPOINTS);
  }
  if (lower === "eu") {
    return cloneEndpoints(EU_CLOUD_ENDPOINTS);
  }

  const parsed = normalizeSelfHostedUrl(trimmed);
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  const hostname = parsed.hostname.toLowerCase();

  if (parsed.protocol === "https:" && parsed.port === "" && normalizedPath === "") {
    if (hostname === "bitwarden.com" || hostname === "vault.bitwarden.com") {
      return cloneEndpoints(US_CLOUD_ENDPOINTS);
    }
    if (hostname === "bitwarden.eu" || hostname === "vault.bitwarden.eu") {
      return cloneEndpoints(EU_CLOUD_ENDPOINTS);
    }
  }

  const baseUrl = `${parsed.origin}${normalizedPath}`;
  return {
    preset: "self-hosted",
    baseUrl,
    apiUrl: `${baseUrl}/api`,
    identityUrl: `${baseUrl}/identity`,
    webVaultUrl: baseUrl,
  };
}
