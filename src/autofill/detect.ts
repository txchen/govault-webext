export interface DetectedLoginFields {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
}

export interface LoginInputClassification {
  kind: "username" | "password";
  strong: boolean;
}

const USERNAME_INPUT_TYPES = new Set(["", "text", "email", "tel"]);

const EXCLUDED_FIELD_RE =
  /\b(search|query|filter|lookup|captcha|otp|totp|mfa|2fa|two[-_ ]?factor|auth[-_ ]?code|verification[-_ ]?code|security[-_ ]?code|sms[-_ ]?code|passcode|coupon|promo|voucher|cvv|cvc)\b/i;

const USERNAME_HINT_RE =
  /\b(user(name)?|e-?mail|login|log[-_ ]?in|sign[-_ ]?in|account|identifier|handle|member|phone|mobile)\b/i;

function getAttr(el: Element, name: string): string {
  return (el.getAttribute(name) ?? "").toLowerCase();
}

function getInputType(input: HTMLInputElement): string {
  return (input.getAttribute("type") ?? input.type ?? "text").toLowerCase();
}

export function isStyleHidden(style: CSSStyleDeclaration): boolean {
  return (
    style.display === "none" ||
    style.visibility === "hidden" ||
    style.visibility === "collapse" ||
    style.opacity === "0"
  );
}

function fieldMetadata(input: HTMLInputElement): string {
  return [
    input.name,
    input.id,
    input.placeholder,
    input.getAttribute("aria-label") ?? "",
    input.getAttribute("autocomplete") ?? "",
  ]
    .filter(Boolean)
    .join(" ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/_/g, " ");
}

export function hasLayoutEngine(doc: Document): boolean {
  const body = doc.body;
  if (!body) {
    return false;
  }
  const rect = body.getBoundingClientRect();
  return rect.width > 0 || rect.height > 0 || body.offsetWidth > 0 || body.offsetHeight > 0;
}

export function isVisibleEditableInput(input: HTMLInputElement, checkRect: boolean): boolean {
  if (input.disabled || input.readOnly || getInputType(input) === "hidden") {
    return false;
  }

  const view = input.ownerDocument?.defaultView;
  let current: HTMLElement | null = input;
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
    const rect = input.getBoundingClientRect();
    if (rect.width <= 1 || rect.height <= 1) {
      return false;
    }
  }

  return true;
}

function isExcludedInput(input: HTMLInputElement): boolean {
  const role = getAttr(input, "role");
  if (role === "searchbox" || role === "combobox") {
    return true;
  }

  const autocomplete = getAttr(input, "autocomplete").trim();
  if (autocomplete === "one-time-code" || autocomplete.startsWith("cc-")) {
    return true;
  }

  const name = input.name.trim().toLowerCase();
  if (name === "q" || name === "s" || name === "query" || name === "search") {
    return true;
  }

  return EXCLUDED_FIELD_RE.test(fieldMetadata(input));
}

function isPasswordCandidate(input: HTMLInputElement): boolean {
  return getInputType(input) === "password" && !isExcludedInput(input);
}

function isUsernameCandidate(input: HTMLInputElement): boolean {
  return USERNAME_INPUT_TYPES.has(getInputType(input)) && !isExcludedInput(input);
}

function scorePasswordInput(input: HTMLInputElement, activeElement: Element | null): number {
  let score = 10;
  const autocomplete = getAttr(input, "autocomplete");
  if (autocomplete.includes("current-password")) {
    score += 30;
  } else if (autocomplete.includes("new-password")) {
    score -= 10;
  }
  if (input === activeElement) {
    score += 15;
  }
  if (input.form) {
    score += 5;
  }
  return score;
}

function scoreUsernameInput(
  input: HTMLInputElement,
  activeElement: Element | null,
  requireStrongSignal: boolean,
): number {
  let score = 0;
  const rawType = getInputType(input);
  const autocomplete = getAttr(input, "autocomplete");

  if (autocomplete.includes("username")) {
    score += 40;
  } else if (autocomplete.includes("email")) {
    score += 35;
  }

  if (rawType === "email") {
    score += 30;
  } else if (rawType === "tel") {
    score += 10;
  }

  if (USERNAME_HINT_RE.test(fieldMetadata(input))) {
    score += 25;
  }

  if (requireStrongSignal && score === 0) {
    return -1;
  }

  if (input === activeElement) {
    score += 15;
  }
  if (input.form) {
    score += 5;
  }

  return score;
}

function findPairedUsername(
  passwordInput: HTMLInputElement,
  allInputs: HTMLInputElement[],
  activeElement: Element | null,
): HTMLInputElement | null {
  const sameForm = passwordInput.form;
  const scoped = sameForm
    ? allInputs.filter((input) => input.form === sameForm)
    : allInputs;

  const passwordIndex = scoped.indexOf(passwordInput);
  if (passwordIndex <= 0) {
    return null;
  }

  return pickBest(
    scoped.slice(0, passwordIndex).filter(isUsernameCandidate),
    (candidate) => {
      const idx = scoped.indexOf(candidate);
      const proximityBonus = Math.max(0, 12 - (passwordIndex - 1 - idx) * 3);
      return scoreUsernameInput(candidate, activeElement, false) + proximityBonus;
    },
  );
}

function pickBest<T>(items: T[], scoreFn: (item: T) => number): T | null {
  let best: T | null = null;
  let bestScore = -1;
  for (const item of items) {
    const score = scoreFn(item);
    if (score > bestScore) {
      best = item;
      bestScore = score;
    }
  }
  return best;
}

function visibleInputs(root: ParentNode, checkRect: boolean): HTMLInputElement[] {
  return Array.from(root.querySelectorAll("input")).filter((input) =>
    isVisibleEditableInput(input, checkRect),
  );
}

export function detectLoginFields(doc: Document): DetectedLoginFields | null {
  const checkRect = hasLayoutEngine(doc);
  const activeElement = doc.activeElement;
  const inputs = visibleInputs(doc, checkRect);

  const bestPassword = pickBest(inputs.filter(isPasswordCandidate), (i) =>
    scorePasswordInput(i, activeElement),
  );
  if (bestPassword) {
    return { username: findPairedUsername(bestPassword, inputs, activeElement), password: bestPassword };
  }

  const bestUsername = pickBest(inputs.filter(isUsernameCandidate), (i) =>
    scoreUsernameInput(i, activeElement, true),
  );
  return bestUsername ? { username: bestUsername, password: null } : null;
}

function hasPasswordPartnerInForm(input: HTMLInputElement, checkRect: boolean): boolean {
  const form = input.form;
  if (!form) return false;
  for (const pw of form.querySelectorAll<HTMLInputElement>('input[type="password"]')) {
    if (pw !== input && isPasswordCandidate(pw) && isVisibleEditableInput(pw, checkRect)) {
      return true;
    }
  }
  return false;
}

export function classifyLoginInput(target: EventTarget | null): LoginInputClassification | null {
  if (!(target instanceof HTMLInputElement) || target.disabled || target.readOnly) {
    return null;
  }

  const rawType = getInputType(target);
  const isPassword = rawType === "password";
  if ((!isPassword && !USERNAME_INPUT_TYPES.has(rawType)) || isExcludedInput(target)) {
    return null;
  }

  const checkRect = hasLayoutEngine(target.ownerDocument);
  const autocomplete = getAttr(target, "autocomplete");

  if (isPassword) {
    return isVisibleEditableInput(target, checkRect)
      ? { kind: "password", strong: !autocomplete.includes("new-password") }
      : null;
  }

  const hasAutocompleteUsername = autocomplete.includes("username");
  const hasPasswordPartner = hasPasswordPartnerInForm(target, checkRect);
  if (
    !hasAutocompleteUsername &&
    !autocomplete.includes("email") &&
    rawType !== "email" &&
    !USERNAME_HINT_RE.test(fieldMetadata(target)) &&
    !hasPasswordPartner
  ) {
    return null;
  }

  return isVisibleEditableInput(target, checkRect)
    ? { kind: "username", strong: hasAutocompleteUsername || hasPasswordPartner }
    : null;
}

function findPairedPassword(
  usernameInput: HTMLInputElement,
  scopedInputs: HTMLInputElement[],
  activeElement: Element | null,
): HTMLInputElement | null {
  const userIndex = scopedInputs.indexOf(usernameInput);
  return pickBest(
    scopedInputs.filter((candidate, i) => {
      if (candidate === usernameInput || !isPasswordCandidate(candidate)) return false;
      if (!usernameInput.form && (candidate.form !== null || (userIndex >= 0 && i < userIndex))) {
        return false;
      }
      return true;
    }),
    (candidate) => {
      const i = scopedInputs.indexOf(candidate);
      const orderBonus = userIndex >= 0 && i > userIndex ? Math.max(0, 12 - (i - userIndex - 1) * 3) : 0;
      return scorePasswordInput(candidate, activeElement) + orderBonus;
    },
  );
}

export function detectLoginFieldsForInput(
  doc: Document,
  targetInput: HTMLInputElement,
): DetectedLoginFields | null {
  const checkRect = hasLayoutEngine(doc);
  if (!targetInput.isConnected || !isVisibleEditableInput(targetInput, checkRect)) {
    return null;
  }

  const scopedInputs = visibleInputs(targetInput.form ?? doc, checkRect);

  if (isPasswordCandidate(targetInput)) {
    const username = findPairedUsername(targetInput, scopedInputs, targetInput);
    return { username, password: targetInput };
  }

  if (isUsernameCandidate(targetInput)) {
    const password = findPairedPassword(targetInput, scopedInputs, targetInput);
    return { username: targetInput, password };
  }

  return null;
}
