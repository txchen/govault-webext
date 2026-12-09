export interface PasskeyCredParam {
  type: string;
  alg: number;
}

export interface PasskeyPrepareCreateRequest {
  rpId?: string;
  rpName?: string;
  userName: string;
  userDisplayName?: string;
  userHandle: string;
  excludeCredentialIds: string[];
  pubKeyCredParams: PasskeyCredParam[];
  userVerification?: string;
}

export interface PasskeySaveTarget {
  cipherId: string;
  revision: string;
  name: string;
  username: string;
}

export type PasskeyPrepareCreateResult =
  | { action: "fallback" }
  | {
      action: "prompt";
      rpId: string;
      rpName: string;
      targets: PasskeySaveTarget[];
    };

export interface PasskeyCreateRequest {
  rpId?: string;
  rpName?: string;
  userName: string;
  userDisplayName?: string;
  userHandle: string;
  challenge: string;
  excludeCredentialIds: string[];
  pubKeyCredParams: PasskeyCredParam[];
  discoverable: boolean;
  credProps?: boolean;
  targetCipherId?: string;
  userVerification?: string;
}

export interface PasskeyCreateResponsePayload {
  id: string;
  rawId: string;
  clientDataJSON: string;
  attestationObject: string;
  authenticatorData: string;
  publicKey: string;
  publicKeyAlgorithm: number;
  transports: string[];
  credPropsRk?: boolean;
}

export interface PasskeyPrepareGetRequest {
  rpId?: string;
  allowCredentialIds: string[];
  userVerification?: string;
}

export interface PasskeyCandidate {
  cipherId: string;
  credentialId: string;
  rpId: string;
  userName: string;
  userDisplayName: string;
  itemName: string;
  reprompt: boolean;
}

export type PasskeyPrepareGetResult =
  | { action: "fallback" }
  | {
      action: "prompt";
      rpId: string;
      credentials: PasskeyCandidate[];
    };

export interface PasskeyAssertRequest {
  rpId?: string;
  challenge: string;
  cipherId: string;
  credentialId: string;
  allowCredentialIds: string[];
  userVerification?: string;
}

export interface PasskeyAssertResponsePayload {
  id: string;
  rawId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle: string | null;
}

export interface PasskeyMainCreatePayload {
  op: "create";
  rpId?: string;
  rpName?: string;
  userName: string;
  userDisplayName?: string;
  userHandle: string;
  challenge: string;
  excludeCredentialIds: string[];
  pubKeyCredParams: PasskeyCredParam[];
  discoverable: boolean;
  credProps?: boolean;
}

export interface PasskeyMainGetPayload {
  op: "get";
  rpId?: string;
  challenge: string;
  allowCredentialIds: string[];
}

export type PasskeyMainRequestPayload = PasskeyMainCreatePayload | PasskeyMainGetPayload;

export interface PasskeyBridgeMessage {
  __gvPasskey: 1;
  dir: "main->isolated" | "isolated->main";
  kind: "request" | "abort" | "ack" | "fallback" | "result" | "error";
  nonce: string;
  payload?: unknown;
}
