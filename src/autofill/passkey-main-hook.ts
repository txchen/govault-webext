const TAG = "__gvPasskey";
const PK = "public-key";
const PLAT = "platform";
const D_OUT = "main->isolated";
const D_IN = "isolated->main";
const G = globalThis;

interface BridgeMsg {
  [TAG]: 1;
  dir: typeof D_OUT | typeof D_IN;
  kind: "request" | "abort" | "ack" | "fallback" | "result" | "error";
  nonce: string;
  payload?: any;
}

interface PendingReq {
  t: number | null;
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
  Uint8Array.from(
    atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)),
    (c) => c.charCodeAt(0),
  ).buffer;

const mk = (ctor: { prototype: object } | undefined, props: Record<string, unknown>) => {
  const o = Object.create(ctor ? ctor.prototype : Object.prototype);
  for (const k in props) {
    Object.defineProperty(o, k, { value: props[k], enumerable: true, configurable: true });
  }
  return o;
};

function buildCredential(op: "create" | "get", d: Record<string, any>): PublicKeyCredential {
  const { id, rawId, credPropsRk, ...respJson } = d;
  const cdj = unb64u(d.clientDataJSON);
  const ad = unb64u(d.authenticatorData);
  const isCreate = op === "create";
  const ext: AuthenticationExtensionsClientOutputs =
    isCreate && typeof credPropsRk === "boolean" ? { credProps: { rk: credPropsRk } } : {};

  let response: object;
  if (isCreate) {
    const pk = unb64u(d.publicKey);
    const tr: string[] = d.transports;
    response = mk(G.AuthenticatorAttestationResponse, {
      clientDataJSON: cdj,
      attestationObject: unb64u(d.attestationObject),
      getTransports: () => [...tr],
      getAuthenticatorData: () => ad.slice(0),
      getPublicKey: () => pk.slice(0),
      getPublicKeyAlgorithm: () => d.publicKeyAlgorithm,
    });
  } else {
    if (respJson.userHandle == null) delete respJson.userHandle;
    response = mk(G.AuthenticatorAssertionResponse, {
      clientDataJSON: cdj,
      authenticatorData: ad,
      signature: unb64u(d.signature),
      userHandle: d.userHandle != null ? unb64u(d.userHandle) : null,
    });
  }

  return mk(G.PublicKeyCredential, {
    id,
    rawId: unb64u(rawId),
    type: PK,
    authenticatorAttachment: PLAT,
    response,
    getClientExtensionResults: () => ({ ...ext }),
    toJSON: () => ({
      id,
      rawId,
      type: PK,
      authenticatorAttachment: PLAT,
      response: respJson,
      clientExtensionResults: { ...ext },
    }),
  }) as PublicKeyCredential;
}

export function installPasskeyMainHook(win: Window): () => void {
  const creds = win.navigator?.credentials;
  if (!creds?.create || !creds.get) return () => {};

  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);
  const pending = new Map<string, PendingReq>();
  const post = (kind: "request" | "abort", nonce: string, payload?: unknown) =>
    win.postMessage({ [TAG]: 1, dir: D_OUT, kind, nonce, payload }, win.location.origin);
  const de = (msg: string | undefined, name: string) => new DOMException(msg || "Aborted.", name);
  const mapIds = (list?: ReadonlyArray<{ id: BufferSource }>) =>
    (list ?? []).map((c) => b64u(c.id));

  const onMsg = (e: MessageEvent): void => {
    if (e.source !== win || e.origin !== win.location.origin) return;
    const m = e.data as BridgeMsg | null;
    const p = m?.[TAG] === 1 && m.dir === D_IN ? pending.get(m.nonce) : undefined;
    if (!p) return;
    if (m!.kind === "ack") {
      if (p.t !== null) {
        win.clearTimeout(p.t);
        p.t = null;
      }
      return;
    }
    p.off();
    if (m!.kind === "fallback") p.fb();
    else if (m!.kind === "result") p.ok(m!.payload);
    else if (m!.kind === "error") {
      p.no(de(m!.payload?.message, m!.payload?.name || "NotAllowedError"));
    }
  };

  win.addEventListener("message", onMsg);

  const send = (
    op: "create" | "get",
    payload: Record<string, unknown>,
    signal: AbortSignal | undefined,
    fbFn: () => Promise<Credential | null>,
  ): Promise<Credential | null> =>
    new Promise((resolve, reject) => {
      const nonce = b64u(crypto.getRandomValues(new Uint8Array(16)));
      const onAbort = () => {
        const p = pending.get(nonce);
        if (!p) return;
        p.off();
        post("abort", nonce);
        reject(signal?.reason ?? de(undefined, "AbortError"));
      };
      const off = () => {
        const p = pending.get(nonce);
        if (p?.t != null) win.clearTimeout(p.t);
        pending.delete(nonce);
        signal?.removeEventListener("abort", onAbort);
      };
      const fb = () => fbFn().then(resolve, reject);
      const t = win.setTimeout(() => {
        if (pending.has(nonce)) {
          off();
          fb();
        }
      }, 500);

      pending.set(nonce, {
        t,
        ok: (data) => {
          try {
            resolve(buildCredential(op, data as Record<string, unknown>));
          } catch (err) {
            reject(err);
          }
        },
        no: reject,
        fb,
        off,
      });
      signal?.addEventListener("abort", onAbort, { once: true });
      post("request", nonce, payload);
    });

  const intercept = <T extends { publicKey?: any; signal?: AbortSignal; mediation?: string }>(
    op: "create" | "get",
    orig: (opts?: T) => Promise<Credential | null>,
    build: (pk: any) => Record<string, unknown> | null,
  ) => (opts?: T) => {
    const pk = opts?.publicKey;
    if (!pk || typeof pk !== "object" || opts?.signal?.aborted || opts?.mediation === "conditional") {
      return orig(opts);
    }
    try {
      const payload = build(pk);
      return payload ? send(op, payload, opts?.signal, () => orig(opts)) : orig(opts);
    } catch {
      return orig(opts);
    }
  };

  creds.create = intercept("create", origCreate, (pk) => {
    const params = Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams : [];
    const sel = pk.authenticatorSelection;
    if (
      sel?.authenticatorAttachment === "cross-platform" ||
      (params.length > 0 && !params.some((p: { type?: string; alg?: number }) => p?.type === PK && p.alg === -7))
    ) {
      return null;
    }
    return {
      op: "create",
      rpId: pk.rp?.id,
      rpName: pk.rp?.name,
      userName: pk.user?.name ?? "",
      userDisplayName: pk.user?.displayName ?? "",
      userHandle: b64u(pk.user.id),
      challenge: b64u(pk.challenge),
      excludeCredentialIds: mapIds(pk.excludeCredentials),
      pubKeyCredParams: params,
      discoverable: !(sel?.residentKey === "discouraged" && sel?.requireResidentKey !== true),
      credProps: !!pk.extensions?.credProps,
    };
  });

  creds.get = intercept("get", origGet, (pk) => ({
    op: "get",
    rpId: pk.rpId,
    challenge: b64u(pk.challenge),
    allowCredentialIds: mapIds(pk.allowCredentials),
  }));

  return () => {
    win.removeEventListener("message", onMsg);
    for (const p of pending.values()) if (p.t !== null) win.clearTimeout(p.t);
    pending.clear();
    creds.create = origCreate;
    creds.get = origGet;
  };
}
