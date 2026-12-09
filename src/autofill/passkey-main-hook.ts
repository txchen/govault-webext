const TAG = "__gvPasskey";
const PK = "public-key";
const PLAT = "platform";
const REQ = "required";
const NA = "NotAllowedError";
const G = globalThis;

interface BridgeMsg {
  [TAG]: 1;
  dir: "main->isolated" | "isolated->main";
  kind: "request" | "abort" | "ack" | "fallback" | "result" | "error";
  nonce: string;
  payload?: any;
}

interface PendingReq {
  t: number;
  dl: number;
  ok: (value: unknown) => void;
  no: (err: unknown) => void;
  fb: () => void;
  off: () => void;
}

const b64u = (buf: BufferSource): string => {
  const b = ArrayBuffer.isView(buf)
    ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
    : new Uint8Array(buf);
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const unb64u = (s: string): ArrayBuffer =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;

const mk = (ctor: { prototype: object } | undefined, props: Record<string, unknown>) => {
  const o = Object.create(ctor?.prototype ?? null);
  for (const k in props) {
    Object.defineProperty(o, k, { value: props[k], enumerable: true, configurable: true });
  }
  return o;
};

function buildCredential(isCreate: boolean, d: Record<string, any>): PublicKeyCredential {
  const { id, rawId, credPropsRk, ...respJson } = d;
  const cdj = unb64u(d.clientDataJSON);
  const ad = unb64u(d.authenticatorData);
  const ext: AuthenticationExtensionsClientOutputs =
    isCreate && typeof credPropsRk === "boolean" ? { credProps: { rk: credPropsRk } } : {};

  if (!isCreate && respJson.userHandle == null) delete respJson.userHandle;
  const response = isCreate
    ? mk(G.AuthenticatorAttestationResponse, {
        clientDataJSON: cdj,
        attestationObject: unb64u(d.attestationObject),
        getTransports: () => [...d.transports],
        getAuthenticatorData: () => ad.slice(0),
        getPublicKey: () => unb64u(d.publicKey),
        getPublicKeyAlgorithm: () => d.publicKeyAlgorithm,
      })
    : mk(G.AuthenticatorAssertionResponse, {
        clientDataJSON: cdj,
        authenticatorData: ad,
        signature: unb64u(d.signature),
        userHandle: d.userHandle != null ? unb64u(d.userHandle) : null,
      });

  const base = { id, rawId, type: PK, authenticatorAttachment: PLAT };
  return mk(G.PublicKeyCredential, {
    ...base,
    rawId: unb64u(rawId),
    response,
    getClientExtensionResults: () => ({ ...ext }),
    toJSON: () => ({ ...base, response: respJson, clientExtensionResults: { ...ext } }),
  }) as PublicKeyCredential;
}

export function installPasskeyMainHook(win: Window): () => void {
  const creds = win.navigator?.credentials;
  if (!creds?.create || !creds.get) return () => {};

  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);
  const org = win.location.origin;
  const pending = new Map<string, PendingReq>();
  const post = (kind: "request" | "abort", nonce: string, payload?: unknown) =>
    win.postMessage({ [TAG]: 1, dir: "main->isolated", kind, nonce, payload }, org);
  const de = (msg?: string, name?: string) => new DOMException(msg || "Aborted.", name || NA);
  const mapIds = (list?: ReadonlyArray<{ id: BufferSource }>) =>
    (list ?? []).map((c) => b64u(c.id));

  const onMsg = (e: MessageEvent): void => {
    if (e.source !== win || e.origin !== org) return;
    const m = e.data as BridgeMsg | null;
    const p = m?.[TAG] === 1 && m.dir === "isolated->main" ? pending.get(m.nonce) : undefined;
    if (!p) return;
    const k = m!.kind;
    if (k === "ack") {
      win.clearTimeout(p.t);
      p.t = win.setTimeout(() => {
        p.off();
        post("abort", m!.nonce);
        p.no(de("Timed out."));
      }, p.dl);
      return;
    }
    p.off();
    if (k === "fallback") p.fb();
    else if (k === "result") p.ok(m!.payload);
    else if (k === "error") p.no(de(m!.payload?.message, m!.payload?.name));
  };

  win.addEventListener("message", onMsg);

  const send = (
    isCreate: boolean,
    payload: Record<string, unknown>,
    signal: AbortSignal | undefined,
    timeout: unknown,
    fbFn: () => Promise<Credential | null>,
  ): Promise<Credential | null> =>
    new Promise((resolve, reject) => {
      const nonce = b64u(crypto.getRandomValues(new Uint8Array(16)));
      const onAbort = () => {
        off();
        post("abort", nonce);
        reject(signal?.reason ?? de(undefined, "AbortError"));
      };
      const off = () => {
        win.clearTimeout(entry.t);
        pending.delete(nonce);
        signal?.removeEventListener("abort", onAbort);
      };
      const fb = () => fbFn().then(resolve, reject);
      const entry: PendingReq = {
        t: win.setTimeout(() => {
          off();
          fb();
        }, 500),
        dl: Math.min(Math.max(+(timeout as number) || 60000, 10000), 120000),
        ok: (data) => {
          try {
            resolve(buildCredential(isCreate, data as Record<string, unknown>));
          } catch (err) {
            reject(err);
          }
        },
        no: reject,
        fb,
        off,
      };
      pending.set(nonce, entry);
      signal?.addEventListener("abort", onAbort, { once: true });
      post("request", nonce, payload);
    });

  const intercept = <T extends { publicKey?: any; signal?: AbortSignal; mediation?: string }>(
    isCreate: boolean,
    orig: (opts?: T) => Promise<Credential | null>,
    build: (pk: any) => Record<string, unknown> | null,
  ) => (opts?: T) => {
    const pk = opts?.publicKey;
    const ex = pk?.extensions;
    if (
      !pk ||
      typeof pk !== "object" ||
      opts.signal?.aborted ||
      opts.mediation === "conditional" ||
      ex?.prf ||
      ex?.largeBlob
    ) {
      return orig(opts);
    }
    try {
      const payload = build(pk);
      return payload ? send(isCreate, payload, opts.signal, pk.timeout, () => orig(opts)) : orig(opts);
    } catch {
      return orig(opts);
    }
  };

  creds.create = intercept(true, origCreate, (pk) => {
    const params = Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams : [];
    const sel = pk.authenticatorSelection;
    const u = pk.user;
    return sel?.authenticatorAttachment === "cross-platform" ||
      sel?.userVerification === REQ ||
      (params.length > 0 &&
        !params.some((p: { type?: string; alg?: number }) => p?.type === PK && p.alg === -7))
      ? null
      : {
          op: "create",
          rpId: pk.rp?.id,
          rpName: pk.rp?.name,
          userName: u?.name ?? "",
          userDisplayName: u?.displayName ?? "",
          userHandle: b64u(u.id),
          challenge: b64u(pk.challenge),
          excludeCredentialIds: mapIds(pk.excludeCredentials),
          pubKeyCredParams: params,
          discoverable: !(sel?.residentKey === "discouraged" && !sel?.requireResidentKey),
          credProps: !!pk.extensions?.credProps,
        };
  });

  creds.get = intercept(false, origGet, (pk) =>
    pk.userVerification === REQ
      ? null
      : {
          op: "get",
          rpId: pk.rpId,
          challenge: b64u(pk.challenge),
          allowCredentialIds: mapIds(pk.allowCredentials),
        },
  );

  return () => {
    win.removeEventListener("message", onMsg);
    for (const p of pending.values()) win.clearTimeout(p.t);
    pending.clear();
    creds.create = origCreate;
    creds.get = origGet;
  };
}
