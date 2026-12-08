export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpConfig {
  secret: Uint8Array<ArrayBuffer>;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
  steam: boolean;
}

export interface TotpResult {
  code: string;
  expiresAt: number;
  period: number;
  remainingSeconds: number;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY";
const STEAM_DIGITS = 5;

const WEB_CRYPTO_HASH: Record<TotpAlgorithm, "SHA-1" | "SHA-256" | "SHA-512"> = {
  SHA1: "SHA-1",
  SHA256: "SHA-256",
  SHA512: "SHA-512",
};

export function decodeBase32(input: string): Uint8Array<ArrayBuffer> {
  const cleaned = input.replace(/\s+/g, "").replace(/=+$/, "").toUpperCase();
  if (cleaned.length === 0) {
    throw new Error("TOTP secret must not be empty");
  }

  const outLength = Math.floor((cleaned.length * 5) / 8);
  const out = new Uint8Array(new ArrayBuffer(outLength));
  let buffer = 0;
  let bitsLeft = 0;
  let index = 0;

  for (let i = 0; i < cleaned.length; i++) {
    const value = BASE32_ALPHABET.indexOf(cleaned[i]!);
    if (value === -1) {
      throw new Error(`Invalid Base32 character: ${cleaned[i]}`);
    }
    buffer = (buffer << 5) | value;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      out[index++] = (buffer >>> bitsLeft) & 0xff;
    }
  }

  if (out.byteLength === 0) {
    throw new Error("TOTP secret is too short");
  }

  return out;
}

function parseAlgorithm(raw: string | null): TotpAlgorithm {
  if (!raw) {
    return "SHA1";
  }
  const normalized = raw.trim().toUpperCase().replace(/-/g, "");
  if (normalized === "SHA1" || normalized === "SHA256" || normalized === "SHA512") {
    return normalized;
  }
  throw new Error(`Unsupported TOTP algorithm: ${raw}`);
}

function parsePositiveInt(raw: string | null, fallback: number, name: string): number {
  if (!raw) {
    return fallback;
  }
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid TOTP ${name}: ${raw}`);
  }
  const parsed = Number(raw.trim());
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`Invalid TOTP ${name}: ${raw}`);
  }
  return parsed;
}

export function parseTotp(raw: string): TotpConfig {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new Error("TOTP secret must not be empty");
  }

  const lower = trimmed.toLowerCase();

  if (lower.startsWith("steam://")) {
    const secretPart = trimmed.slice("steam://".length);
    return {
      secret: decodeBase32(secretPart),
      algorithm: "SHA1",
      digits: STEAM_DIGITS,
      period: 30,
      steam: true,
    };
  }

  if (lower.startsWith("otpauth://")) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      throw new Error("Invalid otpauth URI");
    }

    if (url.host.toLowerCase() !== "totp") {
      throw new Error(`Unsupported otpauth type: ${url.host}`);
    }

    const secretParam = url.searchParams.get("secret");
    if (!secretParam) {
      throw new Error("Missing secret parameter in otpauth URI");
    }

    const steam = url.searchParams.get("encoder")?.toLowerCase() === "steam";
    const algorithm = steam ? "SHA1" : parseAlgorithm(url.searchParams.get("algorithm"));
    const period = parsePositiveInt(url.searchParams.get("period"), 30, "period");
    const digits = steam
      ? STEAM_DIGITS
      : parsePositiveInt(url.searchParams.get("digits"), 6, "digits");

    if (!steam && (digits < 1 || digits > 10)) {
      throw new Error(`Unsupported TOTP digits: ${digits}`);
    }

    return {
      secret: decodeBase32(secretParam),
      algorithm,
      digits,
      period,
      steam,
    };
  }

  return {
    secret: decodeBase32(trimmed),
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    steam: false,
  };
}

export async function generateTotp(
  config: TotpConfig,
  nowMs: number = Date.now(),
): Promise<TotpResult> {
  if (config.period <= 0) {
    throw new Error("TOTP period must be positive");
  }

  const nowSec = Math.floor(nowMs / 1000);
  const counter = Math.floor(nowSec / config.period);
  const expiresAt = (counter + 1) * config.period;
  const remainingSeconds = expiresAt - nowSec;

  const counterBuf = new ArrayBuffer(8);
  new DataView(counterBuf).setBigUint64(0, BigInt(counter), false);

  const hmacKey = await crypto.subtle.importKey(
    "raw",
    config.secret,
    { name: "HMAC", hash: WEB_CRYPTO_HASH[config.algorithm] },
    false,
    ["sign"],
  );
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, counterBuf));

  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);

  let code = "";
  if (config.steam) {
    let value = binary;
    for (let i = 0; i < STEAM_DIGITS; i++) {
      code += STEAM_ALPHABET[value % STEAM_ALPHABET.length]!;
      value = Math.floor(value / STEAM_ALPHABET.length);
    }
  } else {
    const mod = 10 ** config.digits;
    code = (binary % mod).toString().padStart(config.digits, "0");
  }

  return {
    code,
    expiresAt,
    period: config.period,
    remainingSeconds,
  };
}

export async function generateTotpFromRaw(
  raw: string,
  nowMs: number = Date.now(),
): Promise<TotpResult> {
  return generateTotp(parseTotp(raw), nowMs);
}
