import { beforeEach, describe, expect, it, vi } from "vitest";
import { classifyLoginInput, detectLoginFields, detectLoginFieldsForInput } from "../src/autofill/detect";
import { applyLoginFill } from "../src/autofill/fill";

describe("autofill detection and fill", () => {
  beforeEach(() => {
    document.body.innerHTML = "";
  });

  it("detects standard username and password login form", () => {
    document.body.innerHTML = `
      <form>
        <input id="user" name="username" type="text" />
        <input id="pass" name="password" type="password" />
      </form>
    `;

    const fields = detectLoginFields(document);
    expect(fields?.username?.id).toBe("user");
    expect(fields?.password?.id).toBe("pass");
  });

  it("detects email and password login form", () => {
    document.body.innerHTML = `
      <form>
        <input id="mail" type="email" autocomplete="email" />
        <input id="pw" type="password" autocomplete="current-password" />
      </form>
    `;

    const fields = detectLoginFields(document);
    expect(fields?.username?.id).toBe("mail");
    expect(fields?.password?.id).toBe("pw");
  });

  it("detects standalone username field on multi-step login pages", () => {
    document.body.innerHTML = `
      <form>
        <input id="step1-email" type="email" name="identifier" placeholder="Email address" />
        <button type="submit">Next</button>
      </form>
    `;

    const fields = detectLoginFields(document);
    expect(fields?.username?.id).toBe("step1-email");
    expect(fields?.password).toBeNull();
  });

  it("ignores hidden, disabled, readonly, search, captcha, and OTP inputs", () => {
    document.body.innerHTML = `
      <input id="search" type="search" name="q" placeholder="Search site" />
      <input id="hidden-user" type="hidden" name="username" />
      <input id="disabled-user" type="text" name="username" disabled />
      <input id="readonly-user" type="text" name="username" readonly />
      <input id="none-user" type="text" name="username" style="display: none" />
      <input id="captcha" type="text" name="captcha_code" placeholder="Enter captcha" />
      <input id="otp" type="text" autocomplete="one-time-code" name="totp" />
      <form>
        <input id="real-user" type="email" name="email" />
        <input id="real-pass" type="password" name="password" />
      </form>
    `;

    const fields = detectLoginFields(document);
    expect(fields?.username?.id).toBe("real-user");
    expect(fields?.password?.id).toBe("real-pass");
  });

  it("returns null when only non-login search or OTP inputs exist", () => {
    document.body.innerHTML = `
      <input type="text" name="search" placeholder="Search..." />
      <input type="text" name="otp" autocomplete="one-time-code" />
    `;

    expect(detectLoginFields(document)).toBeNull();
  });

  it("handles snake_case and camelCase identifiers while excluding snake_case OTP fields", () => {
    document.body.innerHTML = `
      <form>
        <input id="otp_code" name="otp_code" type="text" />
        <input id="id_username" name="id_username" type="text" />
      </form>
    `;

    expect(detectLoginFields(document)?.username?.id).toBe("id_username");

    document.body.innerHTML = `
      <form>
        <input id="loginEmail" name="loginEmail" type="text" />
      </form>
    `;

    expect(detectLoginFields(document)?.username?.id).toBe("loginEmail");
  });

  it("fills credentials and dispatches input and change events", () => {
    document.body.innerHTML = `
      <form>
        <input id="u" type="email" name="email" />
        <input id="p" type="password" name="password" />
      </form>
    `;

    const userInput = document.getElementById("u") as HTMLInputElement;
    const passInput = document.getElementById("p") as HTMLInputElement;

    const userEvents: string[] = [];
    const passEvents: string[] = [];
    userInput.addEventListener("input", () => userEvents.push("input"));
    userInput.addEventListener("change", () => userEvents.push("change"));
    passInput.addEventListener("input", () => passEvents.push("input"));
    passInput.addEventListener("change", () => passEvents.push("change"));

    const result = applyLoginFill(document, {
      username: "alice@example.com",
      password: "s3cret-password",
    });

    expect(result).toEqual({
      filled: true,
      filledUsername: true,
      filledPassword: true,
    });
    expect(userInput.value).toBe("alice@example.com");
    expect(passInput.value).toBe("s3cret-password");
    expect(userEvents).toEqual(["input", "change"]);
    expect(passEvents).toEqual(["input", "change"]);
  });

  it("fills only username on multi-step login without crashing", () => {
    document.body.innerHTML = `
      <form>
        <input id="u" type="email" autocomplete="username" />
      </form>
    `;
    const onInput = vi.fn();
    const userInput = document.getElementById("u") as HTMLInputElement;
    userInput.addEventListener("input", onInput);

    const result = applyLoginFill(document, {
      username: "alice@example.com",
      password: "unused-password",
    });

    expect(result).toEqual({
      filled: true,
      filledUsername: true,
      filledPassword: false,
    });
    expect(userInput.value).toBe("alice@example.com");
    expect(onInput).toHaveBeenCalledTimes(1);
  });

  it("classifies login inputs and distinguishes strong vs weak fields", () => {
    document.body.innerHTML = `
      <form id="login-form">
        <input id="paired-text" type="text" name="acct" />
        <input id="pw" type="password" autocomplete="current-password" />
      </form>
      <input id="new-pw" type="password" autocomplete="new-password" />
      <input id="auto-user" type="text" autocomplete="username" />
      <input id="newsletter-email" type="email" name="email" />
      <input id="search" type="search" name="q" />
      <input id="otp" type="text" autocomplete="one-time-code" />
      <input id="generic" type="text" name="comment" />
      <input id="readonly-pw" type="password" readonly />
      <textarea id="notes"></textarea>
    `;

    expect(classifyLoginInput(document.getElementById("pw"))).toEqual({
      kind: "password",
      strong: true,
    });
    expect(classifyLoginInput(document.getElementById("paired-text"))).toEqual({
      kind: "username",
      strong: true,
    });
    expect(classifyLoginInput(document.getElementById("auto-user"))).toEqual({
      kind: "username",
      strong: true,
    });
    expect(classifyLoginInput(document.getElementById("new-pw"))).toEqual({
      kind: "password",
      strong: false,
    });
    expect(classifyLoginInput(document.getElementById("newsletter-email"))).toEqual({
      kind: "username",
      strong: false,
    });

    expect(classifyLoginInput(document.getElementById("search"))).toBeNull();
    expect(classifyLoginInput(document.getElementById("otp"))).toBeNull();
    expect(classifyLoginInput(document.getElementById("generic"))).toBeNull();
    expect(classifyLoginInput(document.getElementById("readonly-pw"))).toBeNull();
    expect(classifyLoginInput(document.getElementById("notes"))).toBeNull();
  });

  it("anchors targeted fill to the focused input form when multiple forms exist", () => {
    document.body.innerHTML = `
      <form id="signup">
        <input id="signup-user" type="email" name="email" />
        <input id="signup-pass" type="password" autocomplete="new-password" />
      </form>
      <form id="login">
        <input id="login-user" type="email" name="email" />
        <input id="login-pass" type="password" autocomplete="current-password" />
      </form>
    `;

    const signupUser = document.getElementById("signup-user") as HTMLInputElement;
    const signupPass = document.getElementById("signup-pass") as HTMLInputElement;
    const loginUser = document.getElementById("login-user") as HTMLInputElement;
    const loginPass = document.getElementById("login-pass") as HTMLInputElement;

    const detected = detectLoginFieldsForInput(document, loginUser);
    expect(detected).toEqual({ username: loginUser, password: loginPass });

    const res = applyLoginFill(
      document,
      { username: "alice@example.com", password: "login-secret" },
      loginUser,
    );
    expect(res).toEqual({ filled: true, filledUsername: true, filledPassword: true });
    expect(loginUser.value).toBe("alice@example.com");
    expect(loginPass.value).toBe("login-secret");
    expect(signupUser.value).toBe("");
    expect(signupPass.value).toBe("");
  });
});
