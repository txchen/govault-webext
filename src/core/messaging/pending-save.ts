import {
  extractBaseDomain,
  extractHostname,
  isExcludedFromBaseDomain,
  isIpAddress,
  parseUri,
} from "../uri/match";

export const PENDING_SAVE_TTL_MS = 60_000;

export interface SavePromptMetadata {
  promptId: string;
  mode: "create" | "update";
  host: string;
  username: string;
  itemName: string;
}

export interface PendingSaveEntry {
  prompt: SavePromptMetadata;
  tabId: number;
  origin: string;
  hostname: string;
  baseDomain: string;
  uri: string;
  password: string;
  cipherId?: string;
  expiresAt: number;
  inFlight: boolean;
}

export interface CreatePendingSaveInput {
  mode: "create" | "update";
  url: string;
  host: string;
  username: string;
  itemName: string;
  password: string;
  cipherId?: string;
}

export interface PendingSaveStoreOptions {
  ttlMs?: number;
  now?: () => number;
  generateId?: () => string;
}

export function isHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
    return false;
  }
  return parseUri(trimmed) !== null;
}

export function isSameSiteForPrompt(
  entry: { origin: string; hostname: string; baseDomain: string },
  url: string,
): boolean {
  if (!isHttpUrl(url)) {
    return false;
  }
  const parsed = parseUri(url);
  if (!parsed) {
    return false;
  }
  if (parsed.origin === entry.origin) {
    return true;
  }
  if (entry.origin.startsWith("https:") && parsed.protocol !== "https:") {
    return false;
  }
  const targetHostname = extractHostname(url);
  const targetBaseDomain = extractBaseDomain(url);
  if (
    !entry.hostname ||
    !targetHostname ||
    entry.hostname === "localhost" ||
    targetHostname === "localhost" ||
    isIpAddress(entry.hostname) ||
    isIpAddress(targetHostname) ||
    isExcludedFromBaseDomain(entry.baseDomain, entry.hostname) ||
    isExcludedFromBaseDomain(targetBaseDomain, targetHostname)
  ) {
    return false;
  }
  return (
    targetBaseDomain !== "" && entry.baseDomain !== "" && targetBaseDomain === entry.baseDomain
  );
}

export class PendingSaveStore {
  private readonly entries = new Map<number, PendingSaveEntry>();
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly generateId: () => string;

  constructor(options: PendingSaveStoreOptions = {}) {
    this.ttlMs = options.ttlMs ?? PENDING_SAVE_TTL_MS;
    this.now = options.now ?? (() => Date.now());
    this.generateId = options.generateId ?? (() => crypto.randomUUID());
  }

  set(tabId: number, input: CreatePendingSaveInput): SavePromptMetadata {
    const parsed = parseUri(input.url);
    const origin = parsed ? parsed.origin : "";
    const hostname = extractHostname(input.url);
    const baseDomain = extractBaseDomain(input.url);
    const prompt: SavePromptMetadata = {
      promptId: this.generateId(),
      mode: input.mode,
      host: input.host,
      username: input.username,
      itemName: input.itemName,
    };

    this.entries.set(tabId, {
      prompt,
      tabId,
      origin,
      hostname,
      baseDomain,
      uri: input.url,
      password: input.password,
      ...(input.cipherId ? { cipherId: input.cipherId } : {}),
      expiresAt: this.now() + this.ttlMs,
      inFlight: false,
    });

    return { ...prompt };
  }

  has(tabId: number): boolean {
    const entry = this.entries.get(tabId);
    if (!entry) {
      return false;
    }
    if (this.now() >= entry.expiresAt) {
      this.entries.delete(tabId);
      return false;
    }
    return true;
  }

  getForTab(tabId: number, url: string): SavePromptMetadata | null {
    const entry = this.entries.get(tabId);
    if (!entry) {
      return null;
    }
    if (this.now() >= entry.expiresAt) {
      this.entries.delete(tabId);
      return null;
    }
    if (!isSameSiteForPrompt(entry, url)) {
      this.entries.delete(tabId);
      return null;
    }
    return { ...entry.prompt };
  }

  beginConfirm(tabId: number, promptId: string, url: string): PendingSaveEntry | null {
    const entry = this.entries.get(tabId);
    if (!entry) {
      return null;
    }
    if (this.now() >= entry.expiresAt) {
      this.entries.delete(tabId);
      return null;
    }
    if (entry.inFlight || entry.prompt.promptId !== promptId || !isSameSiteForPrompt(entry, url)) {
      return null;
    }
    entry.inFlight = true;
    return entry;
  }

  completeConfirm(tabId: number, promptId: string): void {
    const entry = this.entries.get(tabId);
    if (entry && entry.prompt.promptId === promptId) {
      this.entries.delete(tabId);
    }
  }

  releaseConfirm(tabId: number, promptId: string): void {
    const entry = this.entries.get(tabId);
    if (entry && entry.prompt.promptId === promptId) {
      entry.inFlight = false;
    }
  }

  dismiss(tabId: number, promptId: string, url: string): boolean {
    const entry = this.entries.get(tabId);
    if (!entry) {
      return false;
    }
    if (this.now() >= entry.expiresAt) {
      this.entries.delete(tabId);
      return false;
    }
    if (entry.prompt.promptId !== promptId || !isSameSiteForPrompt(entry, url)) {
      return false;
    }
    this.entries.delete(tabId);
    return true;
  }

  deleteTab(tabId: number): void {
    this.entries.delete(tabId);
  }

  clearAll(): void {
    this.entries.clear();
  }

  get size(): number {
    return this.entries.size;
  }
}
