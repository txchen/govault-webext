import { parse } from "tldts-experimental";

export interface ValidatedRpContext {
  origin: string;
  originHostname: string;
  rpId: string;
}

const INVALID_RP_ID_CHARS = /[\s:/@?#\\]/;

function stripTrailingDot(host: string): string {
  return host.endsWith(".") ? host.slice(0, -1) : host;
}

function isLocalhostDomain(hostname: string): boolean {
  return hostname === "localhost" || hostname.endsWith(".localhost");
}

function isIpHostname(hostname: string): boolean {
  if (hostname.startsWith("[") || hostname.includes(":")) {
    return true;
  }
  const parsed = parse(hostname, { allowPrivateDomains: true });
  return parsed.isIp === true;
}

function normalizeRequestedRpId(raw: string): string | null {
  if (!raw || INVALID_RP_ID_CHARS.test(raw)) {
    return null;
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(`https://${raw}`);
  } catch {
    return null;
  }
  if (
    parsedUrl.username !== "" ||
    parsedUrl.password !== "" ||
    parsedUrl.port !== "" ||
    parsedUrl.pathname !== "/" ||
    parsedUrl.search !== "" ||
    parsedUrl.hash !== ""
  ) {
    return null;
  }
  const normalized = stripTrailingDot(parsedUrl.hostname.toLowerCase());
  if (!normalized || normalized.startsWith(".") || normalized.includes("..")) {
    return null;
  }
  return normalized;
}

export function validatePasskeyOriginAndRpId(
  senderUrl: string,
  senderFrameId: number | undefined,
  requestedRpId?: string | null,
): ValidatedRpContext | null {
  if (senderFrameId !== 0) {
    return null;
  }

  if (!senderUrl) {
    return null;
  }

  let originUrl: URL;
  try {
    originUrl = new URL(senderUrl);
  } catch {
    return null;
  }

  const originHostname = stripTrailingDot(originUrl.hostname.toLowerCase());
  if (!originHostname) {
    return null;
  }

  const isHttps = originUrl.protocol === "https:";
  const isLocalHttp = originUrl.protocol === "http:" && isLocalhostDomain(originHostname);
  if (!isHttps && !isLocalHttp) {
    return null;
  }

  if (isIpHostname(originHostname)) {
    return null;
  }

  let rpId: string;
  if (requestedRpId === undefined || requestedRpId === null || requestedRpId === "") {
    rpId = originHostname;
  } else if (typeof requestedRpId !== "string") {
    return null;
  } else {
    const normalized = normalizeRequestedRpId(requestedRpId);
    if (!normalized) {
      return null;
    }
    rpId = normalized;
  }

  if (rpId !== originHostname && !originHostname.endsWith(`.${rpId}`)) {
    return null;
  }

  if (isLocalhostDomain(rpId)) {
    if (!isLocalhostDomain(originHostname)) {
      return null;
    }
    return {
      origin: originUrl.origin,
      originHostname,
      rpId,
    };
  }

  if (isIpHostname(rpId)) {
    return null;
  }

  const parsed = parse(rpId, { allowPrivateDomains: true });
  if (parsed.isIp === true || parsed.domain === null || rpId === parsed.publicSuffix) {
    return null;
  }

  return {
    origin: originUrl.origin,
    originHostname,
    rpId,
  };
}
