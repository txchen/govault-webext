export function normalizeBlockedDomain(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || /\s/.test(trimmed)) {
    return "";
  }
  const withoutWildcard = trimmed.startsWith("*.")
    ? trimmed.slice(2)
    : trimmed.replace(/^(https?:\/\/)\*\./, "$1");
  const candidate = withoutWildcard.includes("://")
    ? withoutWildcard
    : `http://${withoutWildcard}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    const hostname = parsed.hostname
      .toLowerCase()
      .replace(/^\*\./, "")
      .replace(/^\.+|\.+$/g, "");
    if (
      !hostname ||
      hostname.includes("*") ||
      hostname.includes("%2a") ||
      hostname.includes("..")
    ) {
      return "";
    }
    return hostname;
  } catch {
    return "";
  }
}

export function normalizeBlockedDomains(raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const seen = new Set<string>();
  const result: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== "string") {
      continue;
    }
    const normalized = normalizeBlockedDomain(entry);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

export function isUrlBlocked(url: string, blockedDomains: readonly string[]): boolean {
  if (blockedDomains.length === 0) {
    return false;
  }
  let hostname = "";
  try {
    const parsed = new URL(url.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return false;
  }
  if (!hostname) {
    return false;
  }
  for (const rawDomain of blockedDomains) {
    const domain = normalizeBlockedDomain(rawDomain);
    if (!domain) {
      continue;
    }
    if (hostname === domain || hostname.endsWith(`.${domain}`)) {
      return true;
    }
  }
  return false;
}
