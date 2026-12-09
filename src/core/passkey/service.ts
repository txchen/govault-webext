import { BackendError, type StandaloneBackend } from "../backend/standalone";
import { isUrlBlocked, type UserSettings } from "../session/session";
import {
  COSE_ALG_ES256,
  credentialIdToWebAuthnId,
  generatePasskeyCredential,
  signPasskeyAssertion,
} from "./crypto";
import { validatePasskeyOriginAndRpId } from "./rp-id";
import type {
  PasskeyAssertRequest,
  PasskeyAssertResponsePayload,
  PasskeyCandidate,
  PasskeyCreateRequest,
  PasskeyCreateResponsePayload,
  PasskeyCredParam,
  PasskeyPrepareCreateRequest,
  PasskeyPrepareCreateResult,
  PasskeyPrepareGetRequest,
  PasskeyPrepareGetResult,
} from "./types";

export interface PasskeyServiceContext {
  senderUrl: string;
  senderFrameId: number | undefined;
  settings: UserSettings;
  isStandaloneActive: boolean;
  standalone: StandaloneBackend;
}

export function supportsEs256(params: ReadonlyArray<PasskeyCredParam> | undefined): boolean {
  if (!Array.isArray(params) || params.length === 0) {
    return true;
  }
  return params.some((entry) => entry && entry.type === "public-key" && entry.alg === COSE_ALG_ES256);
}

function safeWebAuthnId(credentialId: string | null | undefined): string | null {
  if (!credentialId) {
    return null;
  }
  try {
    return credentialIdToWebAuthnId(credentialId);
  } catch {
    return null;
  }
}

function isVaultUnavailableError(err: unknown): boolean {
  return err instanceof BackendError && (err.code === "LOCKED" || err.code === "SIGNED_OUT");
}

export async function preparePasskeyCreate(
  ctx: PasskeyServiceContext,
  req: PasskeyPrepareCreateRequest,
): Promise<PasskeyPrepareCreateResult> {
  const validated = validatePasskeyOriginAndRpId(ctx.senderUrl, ctx.senderFrameId, req.rpId);
  if (!validated) {
    return { action: "fallback" };
  }

  if (!ctx.settings.passkeysEnabled || isUrlBlocked(ctx.senderUrl, ctx.settings.blockedDomains)) {
    return { action: "fallback" };
  }

  if (
    !ctx.isStandaloneActive ||
    !supportsEs256(req.pubKeyCredParams) ||
    req.userVerification === "required"
  ) {
    return { action: "fallback" };
  }

  let existing;
  let targets;
  try {
    [existing, targets] = await Promise.all([
      ctx.standalone.listPasskeysForRpId(validated.rpId),
      ctx.standalone.listPasskeySaveTargets(validated.origin),
    ]);
  } catch (err) {
    if (isVaultUnavailableError(err)) {
      return { action: "fallback" };
    }
    throw err;
  }

  if (Array.isArray(req.excludeCredentialIds) && req.excludeCredentialIds.length > 0) {
    const excludedSet = new Set(req.excludeCredentialIds);
    for (const entry of existing) {
      const webAuthnId = safeWebAuthnId(entry.credential.credentialId);
      if (webAuthnId && excludedSet.has(webAuthnId)) {
        return { action: "fallback" };
      }
    }
  }

  return {
    action: "prompt",
    rpId: validated.rpId,
    rpName: req.rpName?.trim() || validated.rpId,
    targets,
  };
}

export async function createPasskey(
  ctx: PasskeyServiceContext,
  req: PasskeyCreateRequest,
): Promise<PasskeyCreateResponsePayload> {
  const validated = validatePasskeyOriginAndRpId(ctx.senderUrl, ctx.senderFrameId, req.rpId);
  if (!validated) {
    throw new BackendError("ORIGIN_MISMATCH", "Invalid relying party ID for this origin.");
  }

  if (!ctx.settings.passkeysEnabled || isUrlBlocked(ctx.senderUrl, ctx.settings.blockedDomains)) {
    throw new BackendError("INVALID_INPUT", "Passkeys are disabled for this site.");
  }

  if (!ctx.isStandaloneActive) {
    throw new BackendError("INVALID_INPUT", "Passkeys require Standalone mode.");
  }

  if (!supportsEs256(req.pubKeyCredParams)) {
    throw new BackendError("INVALID_INPUT", "Unsupported public key algorithm.");
  }

  if (req.userVerification === "required") {
    throw new BackendError("INVALID_INPUT", "User verification is required.");
  }

  if (!req.challenge || !req.userHandle) {
    throw new BackendError("INVALID_INPUT", "Missing required WebAuthn challenge or user handle.");
  }

  const existing = await ctx.standalone.listPasskeysForRpId(validated.rpId);
  if (Array.isArray(req.excludeCredentialIds) && req.excludeCredentialIds.length > 0) {
    const excludedSet = new Set(req.excludeCredentialIds);
    for (const entry of existing) {
      const webAuthnId = safeWebAuthnId(entry.credential.credentialId);
      if (webAuthnId && excludedSet.has(webAuthnId)) {
        throw new BackendError("INVALID_INPUT", "Credential is already registered.");
      }
    }
  }

  const rpName = req.rpName?.trim() || validated.rpId;
  const userName = req.userName?.trim() || "";
  const userDisplayName = req.userDisplayName?.trim() || userName;

  const generated = await generatePasskeyCredential({
    rpId: validated.rpId,
    rpName,
    origin: validated.origin,
    challenge: req.challenge,
    userHandleBase64Url: req.userHandle,
    userName,
    userDisplayName,
    discoverable: req.discoverable !== false,
    credProps: req.credProps,
  });

  await ctx.standalone.savePasskeyCredential({
    targetCipherId: req.targetCipherId,
    name: rpName,
    username: userName || undefined,
    origin: validated.origin,
    credential: generated.credential,
  });

  return generated.response;
}

export async function preparePasskeyGet(
  ctx: PasskeyServiceContext,
  req: PasskeyPrepareGetRequest,
): Promise<PasskeyPrepareGetResult> {
  const validated = validatePasskeyOriginAndRpId(ctx.senderUrl, ctx.senderFrameId, req.rpId);
  if (!validated) {
    return { action: "fallback" };
  }

  if (!ctx.settings.passkeysEnabled || isUrlBlocked(ctx.senderUrl, ctx.settings.blockedDomains)) {
    return { action: "fallback" };
  }

  if (!ctx.isStandaloneActive || req.userVerification === "required") {
    return { action: "fallback" };
  }

  let stored;
  try {
    stored = await ctx.standalone.listPasskeysForRpId(validated.rpId);
  } catch (err) {
    if (isVaultUnavailableError(err)) {
      return { action: "fallback" };
    }
    throw err;
  }

  const hasAllowList = Array.isArray(req.allowCredentialIds) && req.allowCredentialIds.length > 0;
  const allowSet = hasAllowList ? new Set(req.allowCredentialIds) : null;

  const credentials: PasskeyCandidate[] = [];
  for (const entry of stored) {
    const cred = entry.credential;
    if (
      !cred.credentialId ||
      !cred.keyValue ||
      (cred.keyAlgorithm && cred.keyAlgorithm !== "ECDSA") ||
      (cred.keyCurve && cred.keyCurve !== "P-256")
    ) {
      continue;
    }
    if (allowSet) {
      const webAuthnId = safeWebAuthnId(cred.credentialId);
      if (!webAuthnId || !allowSet.has(webAuthnId)) {
        continue;
      }
    } else if (cred.discoverable === "false") {
      continue;
    }

    credentials.push({
      cipherId: entry.cipherId,
      credentialId: cred.credentialId,
      rpId: validated.rpId,
      userName: cred.userName ?? "",
      userDisplayName: cred.userDisplayName ?? "",
      itemName: entry.itemName,
      reprompt: entry.reprompt,
    });
  }

  if (credentials.length === 0) {
    return { action: "fallback" };
  }

  return {
    action: "prompt",
    rpId: validated.rpId,
    credentials,
  };
}

export async function assertPasskey(
  ctx: PasskeyServiceContext,
  req: PasskeyAssertRequest,
): Promise<PasskeyAssertResponsePayload> {
  const validated = validatePasskeyOriginAndRpId(ctx.senderUrl, ctx.senderFrameId, req.rpId);
  if (!validated) {
    throw new BackendError("ORIGIN_MISMATCH", "Invalid relying party ID for this origin.");
  }

  if (!ctx.settings.passkeysEnabled || isUrlBlocked(ctx.senderUrl, ctx.settings.blockedDomains)) {
    throw new BackendError("INVALID_INPUT", "Passkeys are disabled for this site.");
  }

  if (!ctx.isStandaloneActive) {
    throw new BackendError("INVALID_INPUT", "Passkeys require Standalone mode.");
  }

  if (req.userVerification === "required") {
    throw new BackendError("INVALID_INPUT", "User verification is required.");
  }

  if (!req.challenge || !req.cipherId || !req.credentialId) {
    throw new BackendError("INVALID_INPUT", "Missing required assertion parameters.");
  }

  const credential = await ctx.standalone.getPasskeyForAssertion(
    req.cipherId,
    req.credentialId,
    validated.rpId,
  );

  if (Array.isArray(req.allowCredentialIds) && req.allowCredentialIds.length > 0) {
    const webAuthnId = safeWebAuthnId(credential.credentialId);
    if (!webAuthnId || !req.allowCredentialIds.includes(webAuthnId)) {
      throw new BackendError("NOT_FOUND", "Selected passkey is not allowed by this site.");
    }
  }

  return signPasskeyAssertion({
    credential,
    rpId: validated.rpId,
    origin: validated.origin,
    challenge: req.challenge,
  });
}
