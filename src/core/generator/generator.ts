import { WORDLIST } from "./wordlist";

export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 128;
export const DEFAULT_PASSWORD_LENGTH = 20;

export const PASSPHRASE_MIN_WORDS = 3;
export const PASSPHRASE_MAX_WORDS = 10;
export const DEFAULT_PASSPHRASE_WORDS = 4;

export type PassphraseSeparator = "-" | "_" | "." | " ";

export interface PasswordOptions {
  length?: number;
  uppercase?: boolean;
  lowercase?: boolean;
  numbers?: boolean;
  special?: boolean;
  excludeAmbiguous?: boolean;
}

export interface PassphraseOptions {
  wordCount?: number;
  separator?: PassphraseSeparator;
  capitalize?: boolean;
  includeNumber?: boolean;
}

const UPPERCASE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE_CHARS = "abcdefghijklmnopqrstuvwxyz";
const NUMBER_CHARS = "0123456789";
const SPECIAL_CHARS = "!@#$%^&*";
const AMBIGUOUS_CHARS = new Set(["I", "l", "1", "O", "0"]);

const VALID_SEPARATORS: ReadonlySet<string> = new Set(["-", "_", ".", " "]);
const UINT32_RANGE = 0x1_0000_0000;

function randomUint32(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0]!;
}

export function randomInt(max: number): number {
  if (!Number.isInteger(max) || max <= 0 || max > UINT32_RANGE) {
    throw new RangeError("max must be an integer between 1 and 2^32.");
  }
  if (max === 1) {
    return 0;
  }
  const limit = Math.floor(UINT32_RANGE / max) * max;
  let value = randomUint32();
  while (value >= limit) {
    value = randomUint32();
  }
  return value % max;
}

function shuffleInPlace<T>(items: T[]): T[] {
  for (let i = items.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = items[i]!;
    items[i] = items[j]!;
    items[j] = tmp;
  }
  return items;
}

function filterAmbiguous(chars: string, excludeAmbiguous: boolean): string {
  if (!excludeAmbiguous) {
    return chars;
  }
  let out = "";
  for (const ch of chars) {
    if (!AMBIGUOUS_CHARS.has(ch)) {
      out += ch;
    }
  }
  return out;
}

function clampInteger(value: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  const rounded = Math.trunc(value);
  if (rounded < min) {
    return min;
  }
  if (rounded > max) {
    return max;
  }
  return rounded;
}

export function generatePassword(options: PasswordOptions = {}): string {
  const length = clampInteger(
    options.length,
    DEFAULT_PASSWORD_LENGTH,
    PASSWORD_MIN_LENGTH,
    PASSWORD_MAX_LENGTH,
  );
  const uppercase = options.uppercase ?? true;
  const lowercase = options.lowercase ?? true;
  const numbers = options.numbers ?? true;
  const special = options.special ?? true;
  const excludeAmbiguous = options.excludeAmbiguous ?? false;

  const sets: string[] = [];
  if (uppercase) {
    sets.push(filterAmbiguous(UPPERCASE_CHARS, excludeAmbiguous));
  }
  if (lowercase) {
    sets.push(filterAmbiguous(LOWERCASE_CHARS, excludeAmbiguous));
  }
  if (numbers) {
    sets.push(filterAmbiguous(NUMBER_CHARS, excludeAmbiguous));
  }
  if (special) {
    sets.push(filterAmbiguous(SPECIAL_CHARS, excludeAmbiguous));
  }

  const activeSets = sets.filter((set) => set.length > 0);
  if (activeSets.length === 0) {
    throw new Error("Select at least one character type.");
  }

  const pool = activeSets.join("");
  const chars: string[] = [];

  for (const set of activeSets) {
    chars.push(set[randomInt(set.length)]!);
  }
  while (chars.length < length) {
    chars.push(pool[randomInt(pool.length)]!);
  }

  return shuffleInPlace(chars).join("");
}

export function generatePassphrase(options: PassphraseOptions = {}): string {
  const wordCount = clampInteger(
    options.wordCount,
    DEFAULT_PASSPHRASE_WORDS,
    PASSPHRASE_MIN_WORDS,
    PASSPHRASE_MAX_WORDS,
  );
  const separator: PassphraseSeparator =
    options.separator !== undefined && VALID_SEPARATORS.has(options.separator)
      ? options.separator
      : "-";
  const capitalize = options.capitalize ?? true;
  const includeNumber = options.includeNumber ?? true;

  const words: string[] = [];
  for (let i = 0; i < wordCount; i++) {
    let word = WORDLIST[randomInt(WORDLIST.length)]!;
    if (capitalize) {
      word = word[0]!.toUpperCase() + word.slice(1);
    }
    words.push(word);
  }

  if (includeNumber) {
    const targetIndex = randomInt(wordCount);
    words[targetIndex] = `${words[targetIndex]}${randomInt(10)}`;
  }

  return words.join(separator);
}
