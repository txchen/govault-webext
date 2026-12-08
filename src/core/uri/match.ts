import { getDomain } from "tldts-experimental";
import type { SyncDomains, SyncPolicy, SyncProfileOrganization } from "../api/client";
import { CipherType, type CipherRecord, type CipherUriWire } from "../crypto/cipher";

export const UriMatchMode = {
  BaseDomain: 0,
  Host: 1,
  StartsWith: 2,
  Exact: 3,
  RegExp: 4,
  Never: 5,
} as const;

export type UriMatchMode = (typeof UriMatchMode)[keyof typeof UriMatchMode];

export const POLICY_TYPE_URI_MATCH_DEFAULTS = 16;

const NON_FILLABLE_SCHEMES = [
  "data:",
  "about:",
  "file:",
  "chrome:",
  "chrome-extension:",
  "moz-extension:",
  "javascript:",
  "androidapp:",
  "iosapp:",
] as const;

const DOMAIN_MATCH_EXCLUSIONS: Readonly<Record<string, readonly string[]>> = {
  "google.com": ["script.google.com"],
};

const NON_PORT_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:\/|$))/;
const LOCALHOST_PREFIX_RE = /^localhost(?::\d+)?(?:\/|$)/i;

export interface UriMatchOptions {
  defaultMatchMode?: UriMatchMode;
  equivalentDomains?: ReadonlyMap<string, ReadonlySet<string>>;
}

export interface DefaultUriMatchInput {
  policies?: ReadonlyArray<SyncPolicy> | null;
  organizations?: ReadonlyArray<SyncProfileOrganization> | null;
  userDefault?: UriMatchMode;
}

export function isValidUriMatchMode(value: unknown): value is UriMatchMode {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 5;
}

export function isFillableUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) {
    return false;
  }
  const lower = trimmed.toLowerCase();
  for (const scheme of NON_FILLABLE_SCHEMES) {
    if (lower.startsWith(scheme)) {
      return false;
    }
  }
  return true;
}

export function parseUri(raw: string): URL | null {
  const trimmed = raw.trim();
  if (!trimmed || !isFillableUrl(trimmed)) {
    return null;
  }

  let candidate = trimmed;
  if (!trimmed.includes("://")) {
    if (NON_PORT_SCHEME_RE.test(trimmed)) {
      return null;
    }
    if (!trimmed.includes(".") && !LOCALHOST_PREFIX_RE.test(trimmed)) {
      return null;
    }
    candidate = `http://${trimmed}`;
  }

  try {
    const parsed = new URL(candidate);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.host) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function extractHostname(raw: string): string {
  const parsed = parseUri(raw);
  if (!parsed) {
    return "";
  }
  return parsed.hostname.toLowerCase().replace(/\.$/, "");
}

export function extractHost(raw: string): string {
  const parsed = parseUri(raw);
  if (!parsed) {
    return "";
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) {
    return "";
  }
  let port = parsed.port;
  if (
    (parsed.protocol === "http:" && port === "80") ||
    (parsed.protocol === "https:" && port === "443")
  ) {
    port = "";
  }
  return port ? `${hostname}:${port}` : hostname;
}

export function isIpAddress(hostname: string): boolean {
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return true;
  }
  if (hostname.includes(":")) {
    return true;
  }
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return false;
  }
  return hostname.split(".").every((part) => Number(part) <= 255);
}

export function extractBaseDomain(raw: string): string {
  const hostname = extractHostname(raw);
  if (!hostname) {
    return "";
  }
  if (hostname === "localhost" || isIpAddress(hostname)) {
    return hostname;
  }
  return getDomain(hostname, { allowPrivateDomains: true }) ?? "";
}

export function isExcludedFromBaseDomain(baseDomain: string, hostname: string): boolean {
  const excluded = DOMAIN_MATCH_EXCLUSIONS[baseDomain];
  return excluded !== undefined && excluded.includes(hostname);
}

export function buildEquivalentDomainMap(
  domains?: SyncDomains | null,
): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>();
  if (!domains) {
    return map;
  }

  const addGroup = (group: ReadonlyArray<string> | null | undefined) => {
    if (!group || group.length < 2) {
      return;
    }
    const normalized: string[] = [];
    for (const rawEntry of group) {
      if (typeof rawEntry !== "string") {
        continue;
      }
      const trimmed = rawEntry.trim().toLowerCase();
      if (!trimmed) {
        continue;
      }
      if (
        trimmed.includes("://") &&
        !trimmed.startsWith("http://") &&
        !trimmed.startsWith("https://")
      ) {
        continue;
      }
      const base = extractBaseDomain(trimmed) || (!trimmed.includes("://") ? trimmed : "");
      if (base) {
        normalized.push(base);
      }
    }
    if (normalized.length < 2) {
      return;
    }
    for (const domain of normalized) {
      let peers = map.get(domain);
      if (!peers) {
        peers = new Set<string>();
        map.set(domain, peers);
      }
      for (const peer of normalized) {
        if (peer !== domain) {
          peers.add(peer);
        }
      }
    }
  };

  if (Array.isArray(domains.equivalentDomains)) {
    for (const group of domains.equivalentDomains) {
      addGroup(group);
    }
  }

  if (Array.isArray(domains.globalEquivalentDomains)) {
    for (const entry of domains.globalEquivalentDomains) {
      if (!entry || entry.excluded) {
        continue;
      }
      addGroup(entry.domains);
    }
  }

  return map;
}

function isActiveOrgMember(
  organizationId: string | null | undefined,
  organizations?: ReadonlyArray<SyncProfileOrganization> | null,
): boolean {
  if (!organizationId || !organizations) {
    return false;
  }
  for (const org of organizations) {
    if (org.id === organizationId) {
      return org.enabled !== false && (org.status === 1 || org.status === 2);
    }
  }
  return false;
}

export function resolveDefaultUriMatchMode(input: DefaultUriMatchInput): UriMatchMode {
  if (Array.isArray(input.policies)) {
    for (const policy of input.policies) {
      if (policy.type !== POLICY_TYPE_URI_MATCH_DEFAULTS || !policy.enabled || !policy.data) {
        continue;
      }
      if (
        input.organizations &&
        !isActiveOrgMember(policy.organizationId, input.organizations)
      ) {
        continue;
      }
      const value = policy.data.uriMatchDetection;
      if (isValidUriMatchMode(value)) {
        return value;
      }
    }
  }

  if (isValidUriMatchMode(input.userDefault)) {
    return input.userDefault;
  }

  return UriMatchMode.BaseDomain;
}

export function matchesUri(
  cipherUri: CipherUriWire,
  targetUrl: string,
  options: UriMatchOptions = {},
): boolean {
  const uri = typeof cipherUri.uri === "string" ? cipherUri.uri : "";
  if (!uri || !isFillableUrl(targetUrl)) {
    return false;
  }

  const mode: UriMatchMode = isValidUriMatchMode(cipherUri.match)
    ? cipherUri.match
    : options.defaultMatchMode ?? UriMatchMode.BaseDomain;

  switch (mode) {
    case UriMatchMode.BaseDomain: {
      const targetDomain = extractBaseDomain(targetUrl);
      const uriDomain = extractBaseDomain(uri);
      if (!targetDomain || !uriDomain) {
        return false;
      }
      const targetHostname = extractHostname(targetUrl);
      const uriHostname = extractHostname(uri);
      if (
        isExcludedFromBaseDomain(targetDomain, targetHostname) ||
        isExcludedFromBaseDomain(uriDomain, uriHostname)
      ) {
        return false;
      }
      if (uriDomain === targetDomain) {
        return true;
      }
      return options.equivalentDomains?.get(targetDomain)?.has(uriDomain) ?? false;
    }

    case UriMatchMode.Host: {
      const targetHost = extractHost(targetUrl);
      const uriHost = extractHost(uri);
      return targetHost !== "" && targetHost === uriHost;
    }

    case UriMatchMode.StartsWith:
      return targetUrl.startsWith(uri);

    case UriMatchMode.Exact:
      return targetUrl === uri;

    case UriMatchMode.RegExp:
      try {
        return new RegExp(uri, "i").test(targetUrl);
      } catch {
        return false;
      }

    case UriMatchMode.Never:
      return false;
  }
}

export function isFillableLoginCipher(cipher: CipherRecord): boolean {
  return (
    cipher.deletedDate == null &&
    cipher.archivedDate == null &&
    cipher.type === CipherType.Login &&
    cipher.login != null
  );
}

export function matchesCipher(
  cipher: CipherRecord,
  targetUrl: string,
  options: UriMatchOptions = {},
): boolean {
  if (!isFillableLoginCipher(cipher) || !isFillableUrl(targetUrl)) {
    return false;
  }
  const uris = cipher.login?.uris;
  if (!Array.isArray(uris) || uris.length === 0) {
    return false;
  }
  return uris.some((entry) => matchesUri(entry, targetUrl, options));
}

export function filterMatchingCiphers(
  ciphers: ReadonlyArray<CipherRecord>,
  targetUrl: string,
  options: UriMatchOptions = {},
): CipherRecord[] {
  if (!isFillableUrl(targetUrl)) {
    return [];
  }
  return ciphers.filter((cipher) => matchesCipher(cipher, targetUrl, options));
}
