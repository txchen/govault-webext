export interface DetectedLoginFields {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
}

const USERNAME_INPUT_TYPES = new Set(["", "text", "email", "tel"]);

const EXCLUDED_FIELD_RE =
  /\b(search|query|filter|lookup|captcha|otp|totp|mfa|2fa|two[-_ ]?factor|auth[-_ ]?code|verification[-_ ]?code|security[-_ ]?code|sms[-_ ]?code|passcode|coupon|promo|voucher|cvv|cvc)\b/i;

const USERNAME_HINT_RE =
  /\b(user(name)?|e-?mail|login|log[-_ ]?in|sign[-_ ]?in|account|identifier|handle|member|phone|mobile)\b/i;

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

function hasLayoutEngine(doc: Document): boolean {
  const body = doc.body;
  if (!body) {
    return false;
  }
  const rect = body.getBoundingClientRect();
  return rect.width > 0 || rect.height > 0 || body.offsetWidth > 0 || body.offsetHeight > 0;
}

export function isVisibleEditableInput(input: HTMLInputElement, checkRect: boolean): boolean {
  if (input.disabled || input.readOnly) {
    return false;
  }

  const rawType = (input.getAttribute("type") ?? input.type ?? "text").toLowerCase();
  if (rawType === "hidden") {
    return false;
  }

  const view = input.ownerDocument?.defaultView;
  let current: HTMLElement | null = input;
  while (current) {
    if (current.hidden || current.getAttribute("aria-hidden") === "true") {
      return false;
    }
    if (view) {
      const style = view.getComputedStyle(current);
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        style.visibility === "collapse" ||
        style.opacity === "0"
      ) {
        return false;
      }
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
  const role = (input.getAttribute("role") ?? "").toLowerCase();
  if (role === "searchbox" || role === "combobox") {
    return true;
  }

  const autocomplete = (input.getAttribute("autocomplete") ?? "").toLowerCase().trim();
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
  const rawType = (input.getAttribute("type") ?? input.type ?? "").toLowerCase();
  if (rawType !== "password") {
    return false;
  }
  return !isExcludedInput(input);
}

function isUsernameCandidate(input: HTMLInputElement): boolean {
  const rawType = (input.getAttribute("type") ?? input.type ?? "text").toLowerCase();
  if (!USERNAME_INPUT_TYPES.has(rawType)) {
    return false;
  }
  return !isExcludedInput(input);
}

function scorePasswordInput(input: HTMLInputElement, activeElement: Element | null): number {
  let score = 10;
  const autocomplete = (input.getAttribute("autocomplete") ?? "").toLowerCase();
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
  const rawType = (input.getAttribute("type") ?? input.type ?? "text").toLowerCase();
  const autocomplete = (input.getAttribute("autocomplete") ?? "").toLowerCase();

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

  let best: HTMLInputElement | null = null;
  let bestScore = -1;

  for (let i = passwordIndex - 1; i >= 0; i--) {
    const candidate = scoped[i];
    if (!candidate || !isUsernameCandidate(candidate)) {
      continue;
    }
    const proximityBonus = Math.max(0, 12 - (passwordIndex - 1 - i) * 3);
    const score = scoreUsernameInput(candidate, activeElement, false) + proximityBonus;
    if (score > bestScore) {
      best = candidate;
      bestScore = score;
    }
  }

  return best;
}

export function detectLoginFields(doc: Document): DetectedLoginFields | null {
  const checkRect = hasLayoutEngine(doc);
  const activeElement = doc.activeElement;
  const inputs = Array.from(doc.querySelectorAll("input")).filter((input) =>
    isVisibleEditableInput(input, checkRect),
  );

  const passwordInputs = inputs.filter(isPasswordCandidate);
  if (passwordInputs.length > 0) {
    let bestPassword = passwordInputs[0]!;
    let bestPasswordScore = scorePasswordInput(bestPassword, activeElement);
    for (let i = 1; i < passwordInputs.length; i++) {
      const candidate = passwordInputs[i]!;
      const score = scorePasswordInput(candidate, activeElement);
      if (score > bestPasswordScore) {
        bestPassword = candidate;
        bestPasswordScore = score;
      }
    }

    const username = findPairedUsername(bestPassword, inputs, activeElement);
    return { username, password: bestPassword };
  }

  let bestUsername: HTMLInputElement | null = null;
  let bestUsernameScore = -1;
  for (const input of inputs) {
    if (!isUsernameCandidate(input)) {
      continue;
    }
    const score = scoreUsernameInput(input, activeElement, true);
    if (score > bestUsernameScore) {
      bestUsername = input;
      bestUsernameScore = score;
    }
  }

  if (bestUsername) {
    return { username: bestUsername, password: null };
  }

  return null;
}
