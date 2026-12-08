import type { CipherCard, CipherIdentity } from "../core/backend/types";
import {
  detectLoginFields,
  detectLoginFieldsForInput,
  hasLayoutEngine,
  isStyleHidden,
} from "./detect";

export interface LoginCredentials {
  username: string;
  password: string;
}

export interface FillResult {
  filled: boolean;
  filledUsername: boolean;
  filledPassword: boolean;
}

export interface StructuredFillResult {
  filled: boolean;
  filledCount: number;
}

export type CardFillData = CipherCard;
export type IdentityFillData = CipherIdentity;

type FillableField = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
  HTMLInputElement.prototype,
  "value",
)?.set;

const nativeSelectValueSetter = Object.getOwnPropertyDescriptor(
  HTMLSelectElement.prototype,
  "value",
)?.set;

const nativeTextAreaValueSetter = Object.getOwnPropertyDescriptor(
  HTMLTextAreaElement.prototype,
  "value",
)?.set;

const NON_FILLABLE_INPUT_TYPES = new Set([
  "hidden",
  "checkbox",
  "radio",
  "submit",
  "button",
  "reset",
  "file",
  "image",
  "range",
  "color",
  "search",
  "date",
  "week",
  "time",
  "datetime-local",
]);

const SEARCH_FIELD_NAMES = new Set(["q", "query", "search"]);

const AUTOCOMPLETE_MODIFIERS = new Set([
  "billing",
  "shipping",
  "home",
  "work",
  "mobile",
  "fax",
  "pager",
  "webauthn",
]);

export function setInputValue(input: HTMLInputElement, value: string): void {
  if (nativeInputValueSetter) {
    nativeInputValueSetter.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

function setTextAreaValue(textarea: HTMLTextAreaElement, value: string): void {
  if (nativeTextAreaValueSetter) {
    nativeTextAreaValueSetter.call(textarea, value);
  } else {
    textarea.value = value;
  }
  textarea.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  textarea.dispatchEvent(new Event("change", { bubbles: true }));
}

function setSelectOptionValue(select: HTMLSelectElement, candidates: string[]): boolean {
  const normalized = candidates
    .map((c) => c.trim().toLowerCase())
    .filter((c) => c.length > 0);
  if (normalized.length === 0) {
    return false;
  }

  let matchedValue: string | null = null;
  for (const option of Array.from(select.options)) {
    const optVal = option.value.trim().toLowerCase();
    const optText = (option.textContent ?? "").trim().toLowerCase();
    if (normalized.includes(optVal) || normalized.includes(optText)) {
      matchedValue = option.value;
      break;
    }
  }

  if (matchedValue === null) {
    for (const option of Array.from(select.options)) {
      const optText = (option.textContent ?? "").trim().toLowerCase();
      if (normalized.some((c) => optText.startsWith(`${c} `) || optText.startsWith(`${c}-`) || optText.startsWith(`${c}/`))) {
        matchedValue = option.value;
        break;
      }
    }
  }

  if (matchedValue === null) {
    return false;
  }

  if (nativeSelectValueSetter) {
    nativeSelectValueSetter.call(select, matchedValue);
  } else {
    select.value = matchedValue;
  }
  select.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  select.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

function setFieldValue(field: FillableField, value: string, selectCandidates?: string[]): boolean {
  if (!value) {
    return false;
  }
  if (field instanceof HTMLSelectElement) {
    return setSelectOptionValue(field, selectCandidates ?? [value]);
  }
  if (field instanceof HTMLTextAreaElement) {
    setTextAreaValue(field, value);
    return true;
  }
  setInputValue(field, value);
  return true;
}

function isVisibleEditableField(field: FillableField, checkRect: boolean): boolean {
  if (field.disabled) {
    return false;
  }
  const role = (field.getAttribute("role") ?? "").trim().toLowerCase();
  if (role === "searchbox") {
    return false;
  }
  if (SEARCH_FIELD_NAMES.has(field.name.trim().toLowerCase())) {
    return false;
  }
  if (field instanceof HTMLInputElement) {
    const type = (field.getAttribute("type") ?? field.type ?? "text").toLowerCase();
    if (field.readOnly || NON_FILLABLE_INPUT_TYPES.has(type)) {
      return false;
    }
  } else if (field instanceof HTMLTextAreaElement && field.readOnly) {
    return false;
  }

  const view = field.ownerDocument?.defaultView;
  let current: HTMLElement | null = field;
  while (current) {
    if (current.hidden || current.getAttribute("aria-hidden") === "true") {
      return false;
    }
    if (view && isStyleHidden(view.getComputedStyle(current))) {
      return false;
    }
    current = current.parentElement;
  }

  if (checkRect) {
    const rect = field.getBoundingClientRect();
    if (rect.width <= 1 || rect.height <= 1) {
      return false;
    }
  }

  return true;
}

function getAutocompleteToken(field: FillableField): string {
  const raw = (field.getAttribute("autocomplete") ?? "").trim().toLowerCase();
  if (!raw || raw === "off" || raw === "on") {
    return "";
  }
  const tokens = raw.split(/\s+/);
  for (let i = tokens.length - 1; i >= 0; i--) {
    const token = tokens[i]!;
    if (!token.startsWith("section-") && !AUTOCOMPLETE_MODIFIERS.has(token)) {
      return token;
    }
  }
  return "";
}

function fieldHintText(field: FillableField): string {
  return [
    field.name,
    field.id,
    field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement
      ? field.placeholder
      : "",
    field.getAttribute("aria-label") ?? "",
  ]
    .filter(Boolean)
    .join(" ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/_/g, " ");
}

function formatCardExp(expMonth?: string, expYear?: string): string {
  const monthNum = expMonth ? Number.parseInt(expMonth.trim(), 10) : Number.NaN;
  const yearTrimmed = expYear?.trim() ?? "";
  if (Number.isNaN(monthNum) || monthNum < 1 || monthNum > 12 || !yearTrimmed) {
    return "";
  }
  const mm = String(monthNum).padStart(2, "0");
  const yy = yearTrimmed.length >= 2 ? yearTrimmed.slice(-2) : yearTrimmed.padStart(2, "0");
  return `${mm}/${yy}`;
}

function formatCardExpIsoMonth(expMonth?: string, expYear?: string): string {
  const monthNum = expMonth ? Number.parseInt(expMonth.trim(), 10) : Number.NaN;
  const yearTrimmed = expYear?.trim() ?? "";
  if (Number.isNaN(monthNum) || monthNum < 1 || monthNum > 12 || !yearTrimmed) {
    return "";
  }
  const mm = String(monthNum).padStart(2, "0");
  const yyyy = yearTrimmed.length === 2 ? `20${yearTrimmed}` : yearTrimmed;
  if (!/^\d{4}$/.test(yyyy)) {
    return "";
  }
  return `${yyyy}-${mm}`;
}

function monthCandidates(expMonth?: string): string[] {
  const raw = expMonth?.trim() ?? "";
  if (!raw) {
    return [];
  }
  const num = Number.parseInt(raw, 10);
  if (Number.isNaN(num) || num < 1 || num > 12) {
    return [raw];
  }
  return [String(num).padStart(2, "0"), String(num)];
}

function yearCandidates(expYear?: string): string[] {
  const raw = expYear?.trim() ?? "";
  if (!raw) {
    return [];
  }
  if (raw.length === 4) {
    return [raw, raw.slice(-2)];
  }
  if (raw.length === 2) {
    return [`20${raw}`, raw];
  }
  return [raw];
}

type CardFieldKind =
  | "cc-name"
  | "cc-number"
  | "cc-exp"
  | "cc-exp-month"
  | "cc-exp-year"
  | "cc-csc";

const CARD_FALLBACK_RULES: ReadonlyArray<[CardFieldKind, RegExp]> = [
  ["cc-csc", /\b(cvv|cvc|csc|cvn|security[- ]?code|card[- ]?code)\b/i],
  ["cc-exp-month", /\b(exp(ir(y|ation))?[- ]?month|cc[- ]?exp[- ]?month|card[- ]?month)\b/i],
  ["cc-exp-year", /\b(exp(ir(y|ation))?[- ]?year|cc[- ]?exp[- ]?year|card[- ]?year)\b/i],
  [
    "cc-exp",
    /\b(cc[- ]?exp(ir(y|ation))?|card[- ]?exp(ir(y|ation))?|exp(ir(y|ation))?[- ]?date|mm\s*\/\s*yy(yy)?)\b/i,
  ],
  ["cc-number", /\b(card[- ]?num(ber)?|cc[- ]?num(ber)?|credit[- ]?card|cardnumber)\b/i],
  ["cc-name", /\b(card[- ]?(holder|name)|cc[- ]?name|name[- ]?on[- ]?card)\b/i],
];

const CARD_AUTOCOMPLETE_MAP: Readonly<Record<string, CardFieldKind>> = {
  "cc-name": "cc-name",
  "cc-number": "cc-number",
  "cc-exp": "cc-exp",
  "cc-exp-month": "cc-exp-month",
  "cc-exp-year": "cc-exp-year",
  "cc-csc": "cc-csc",
};

function classifyCardField(field: FillableField): CardFieldKind | null {
  const token = getAutocompleteToken(field);
  if (token) {
    return CARD_AUTOCOMPLETE_MAP[token] ?? null;
  }

  const isPassword =
    field instanceof HTMLInputElement &&
    (field.getAttribute("type") ?? field.type ?? "").toLowerCase() === "password";
  const hint = fieldHintText(field);
  for (const [kind, pattern] of CARD_FALLBACK_RULES) {
    if (isPassword && kind !== "cc-csc") {
      continue;
    }
    if (pattern.test(hint)) {
      return kind;
    }
  }
  return null;
}

export function applyCardFill(doc: Document, card: CardFillData): StructuredFillResult {
  const checkRect = hasLayoutEngine(doc);
  const fields = Array.from(
    doc.querySelectorAll<FillableField>("input, select, textarea"),
  ).filter((field) => isVisibleEditableField(field, checkRect));

  const expCombined = formatCardExp(card.expMonth, card.expYear);
  const expIsoMonth = formatCardExpIsoMonth(card.expMonth, card.expYear);
  const expMonthPadded = card.expMonth
    ? String(Number.parseInt(card.expMonth.trim(), 10) || card.expMonth.trim()).padStart(2, "0")
    : "";

  let filledCount = 0;

  for (const field of fields) {
    const kind = classifyCardField(field);
    if (!kind) {
      continue;
    }

    let ok = false;
    switch (kind) {
      case "cc-name":
        ok = setFieldValue(field, card.cardholderName ?? "");
        break;
      case "cc-number":
        ok = setFieldValue(field, card.number ?? "");
        break;
      case "cc-exp": {
        const isMonthInput =
          field instanceof HTMLInputElement &&
          (field.getAttribute("type") ?? field.type ?? "").toLowerCase() === "month";
        ok = setFieldValue(field, isMonthInput ? expIsoMonth : expCombined);
        break;
      }
      case "cc-exp-month":
        ok = setFieldValue(field, expMonthPadded, monthCandidates(card.expMonth));
        break;
      case "cc-exp-year":
        ok = setFieldValue(field, card.expYear?.trim() ?? "", yearCandidates(card.expYear));
        break;
      case "cc-csc":
        ok = setFieldValue(field, card.code ?? "");
        break;
    }

    if (ok) {
      filledCount++;
    }
  }

  return { filled: filledCount > 0, filledCount };
}

type IdentityFieldKind =
  | "given-name"
  | "additional-name"
  | "family-name"
  | "name"
  | "email"
  | "tel"
  | "street-address"
  | "address-line1"
  | "address-line2"
  | "address-level2"
  | "address-level1"
  | "postal-code"
  | "country"
  | "organization"
  | "username";

const IDENTITY_AUTOCOMPLETE_MAP: Readonly<Record<string, IdentityFieldKind>> = {
  "given-name": "given-name",
  "additional-name": "additional-name",
  "family-name": "family-name",
  name: "name",
  email: "email",
  tel: "tel",
  "tel-national": "tel",
  "street-address": "street-address",
  "address-line1": "address-line1",
  "address-line2": "address-line2",
  "address-level2": "address-level2",
  "address-level1": "address-level1",
  "postal-code": "postal-code",
  country: "country",
  "country-name": "country",
  organization: "organization",
  username: "username",
};

const IDENTITY_FALLBACK_RULES: ReadonlyArray<[IdentityFieldKind, RegExp]> = [
  ["given-name", /\b(first[- ]?name|given[- ]?name|fname)\b/i],
  ["additional-name", /\b(middle[- ]?name|additional[- ]?name|mname)\b/i],
  ["family-name", /\b(last[- ]?name|family[- ]?name|surname|lname)\b/i],
  ["email", /\b(e-?mail)\b/i],
  ["tel", /\b(phone|tel(ephone)?|mobile)\b/i],
  ["address-line2", /\b(address[- ]?2|address[- ]?line[- ]?2|apt|suite)\b/i],
  ["address-line1", /\b(address[- ]?1|address[- ]?line[- ]?1|street[- ]?address|street|addr1)\b/i],
  ["address-level2", /\b(city|town|locality)\b/i],
  ["address-level1", /\b(state|province|region)\b/i],
  ["postal-code", /\b(postal[- ]?code|post[- ]?code|zip([- ]?code)?)\b/i],
  ["country", /\b(country)\b/i],
  ["organization", /\b(company|organization|organisation|org)\b/i],
  ["name", /\b(full[- ]?name|your[- ]?name)\b/i],
];

function classifyIdentityField(field: FillableField): IdentityFieldKind | null {
  if (
    field instanceof HTMLInputElement &&
    (field.getAttribute("type") ?? field.type ?? "").toLowerCase() === "password"
  ) {
    return null;
  }

  const token = getAutocompleteToken(field);
  if (token) {
    return IDENTITY_AUTOCOMPLETE_MAP[token] ?? null;
  }

  if (field instanceof HTMLInputElement) {
    const inputType = (field.getAttribute("type") ?? field.type ?? "").toLowerCase();
    if (inputType === "email") {
      return "email";
    }
    if (inputType === "tel") {
      return "tel";
    }
  }

  const hint = fieldHintText(field);
  for (const [kind, pattern] of IDENTITY_FALLBACK_RULES) {
    if (pattern.test(hint)) {
      return kind;
    }
  }
  return null;
}

export function applyIdentityFill(
  doc: Document,
  identity: IdentityFillData,
): StructuredFillResult {
  const checkRect = hasLayoutEngine(doc);
  const fields = Array.from(
    doc.querySelectorAll<FillableField>("input, select, textarea"),
  ).filter((field) => isVisibleEditableField(field, checkRect));

  const fullName = [identity.firstName, identity.middleName, identity.lastName]
    .filter((part): part is string => Boolean(part && part.trim()))
    .join(" ");
  const streetFull = [identity.address1, identity.address2]
    .filter((part): part is string => Boolean(part && part.trim()))
    .join(", ");

  let filledCount = 0;

  for (const field of fields) {
    const kind = classifyIdentityField(field);
    if (!kind) {
      continue;
    }

    let value = "";
    switch (kind) {
      case "given-name":
        value = identity.firstName ?? "";
        break;
      case "additional-name":
        value = identity.middleName ?? "";
        break;
      case "family-name":
        value = identity.lastName ?? "";
        break;
      case "name":
        value = fullName;
        break;
      case "email":
        value = identity.email ?? "";
        break;
      case "tel":
        value = identity.phone ?? "";
        break;
      case "street-address":
        value = field instanceof HTMLTextAreaElement ? streetFull : identity.address1 ?? "";
        break;
      case "address-line1":
        value = identity.address1 ?? "";
        break;
      case "address-line2":
        value = identity.address2 ?? "";
        break;
      case "address-level2":
        value = identity.city ?? "";
        break;
      case "address-level1":
        value = identity.state ?? "";
        break;
      case "postal-code":
        value = identity.postalCode ?? "";
        break;
      case "country":
        value = identity.country ?? "";
        break;
      case "organization":
        value = identity.company ?? "";
        break;
      case "username":
        value = identity.username ?? "";
        break;
    }

    if (setFieldValue(field, value)) {
      filledCount++;
    }
  }

  return { filled: filledCount > 0, filledCount };
}

export function applyLoginFill(
  doc: Document,
  credentials: LoginCredentials,
  targetInput?: HTMLInputElement | null,
): FillResult {
  const fields = targetInput
    ? detectLoginFieldsForInput(doc, targetInput)
    : detectLoginFields(doc);
  if (!fields) {
    return { filled: false, filledUsername: false, filledPassword: false };
  }

  let filledUsername = false;
  let filledPassword = false;

  if (fields.username && credentials.username.length > 0) {
    setInputValue(fields.username, credentials.username);
    filledUsername = true;
  }

  if (fields.password && credentials.password.length > 0) {
    setInputValue(fields.password, credentials.password);
    filledPassword = true;
  }

  return {
    filled: filledUsername || filledPassword,
    filledUsername,
    filledPassword,
  };
}
