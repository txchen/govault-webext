import { detectLoginFields, detectLoginFieldsForInput } from "./detect";

export interface LoginCredentials {
  username: string;
  password: string;
}

export interface FillResult {
  filled: boolean;
  filledUsername: boolean;
  filledPassword: boolean;
}

const nativeValueSetter = Object.getOwnPropertyDescriptor(
  HTMLInputElement.prototype,
  "value",
)?.set;

export function setInputValue(input: HTMLInputElement, value: string): void {
  if (nativeValueSetter) {
    nativeValueSetter.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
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
