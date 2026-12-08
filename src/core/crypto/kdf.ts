import { argon2id } from "hash-wasm";
import { base64Encode, toBufferSource, utf8Encode, zeroBytes } from "./bytes";

export const KdfType = {
  PBKDF2: 0,
  Argon2id: 1,
} as const;

export type KdfType = (typeof KdfType)[keyof typeof KdfType];

export interface KdfConfig {
  type: KdfType;
  iterations: number;
  memory?: number;
  parallelism?: number;
}

export const MIN_PBKDF2_ITERATIONS = 5000;
export const MIN_ARGON2_ITERATIONS = 2;
export const MIN_ARGON2_MEMORY_MB = 16;
export const MIN_ARGON2_PARALLELISM = 1;

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function validateKdf(config: KdfConfig): void {
  if (config.type === KdfType.PBKDF2) {
    if (!Number.isInteger(config.iterations) || config.iterations < MIN_PBKDF2_ITERATIONS) {
      throw new Error(`PBKDF2 iterations must be at least ${MIN_PBKDF2_ITERATIONS}`);
    }
    return;
  }

  if (config.type === KdfType.Argon2id) {
    if (!Number.isInteger(config.iterations) || config.iterations < MIN_ARGON2_ITERATIONS) {
      throw new Error(`Argon2id iterations must be at least ${MIN_ARGON2_ITERATIONS}`);
    }
    if (
      config.memory === undefined ||
      !Number.isInteger(config.memory) ||
      config.memory < MIN_ARGON2_MEMORY_MB
    ) {
      throw new Error(`Argon2id memory must be at least ${MIN_ARGON2_MEMORY_MB} MiB`);
    }
    if (
      config.parallelism === undefined ||
      !Number.isInteger(config.parallelism) ||
      config.parallelism < MIN_ARGON2_PARALLELISM
    ) {
      throw new Error(`Argon2id parallelism must be at least ${MIN_ARGON2_PARALLELISM}`);
    }
    return;
  }

  throw new Error(`Unsupported KDF type: ${String(config.type)}`);
}

export async function deriveMasterKey(
  password: string | Uint8Array,
  email: string,
  config: KdfConfig,
): Promise<Uint8Array<ArrayBuffer>> {
  validateKdf(config);

  const normalizedEmail = normalizeEmail(email);
  const ownedPassword = typeof password === "string";
  const passwordBytes = ownedPassword ? utf8Encode(password) : toBufferSource(password);
  const emailBytes = utf8Encode(normalizedEmail);

  try {
    if (config.type === KdfType.PBKDF2) {
      const baseKey = await crypto.subtle.importKey("raw", passwordBytes, "PBKDF2", false, [
        "deriveBits",
      ]);
      const bits = await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt: emailBytes,
          iterations: config.iterations,
        },
        baseKey,
        256,
      );
      return new Uint8Array(bits);
    }

    const saltHash = new Uint8Array(await crypto.subtle.digest("SHA-256", emailBytes));
    try {
      const derived = await argon2id({
        password: passwordBytes,
        salt: saltHash,
        iterations: config.iterations,
        memorySize: config.memory! * 1024,
        parallelism: config.parallelism!,
        hashLength: 32,
        outputType: "binary",
      });
      return toBufferSource(derived);
    } finally {
      zeroBytes(saltHash);
    }
  } finally {
    if (ownedPassword) {
      zeroBytes(passwordBytes);
    }
    zeroBytes(emailBytes);
  }
}

export async function deriveMasterPasswordHash(
  masterKey: Uint8Array,
  password: string | Uint8Array,
): Promise<string> {
  if (masterKey.byteLength !== 32) {
    throw new Error("Master key must be 32 bytes");
  }

  const ownedPassword = typeof password === "string";
  const passwordBytes = ownedPassword ? utf8Encode(password) : toBufferSource(password);

  try {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      toBufferSource(masterKey),
      "PBKDF2",
      false,
      ["deriveBits"],
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: passwordBytes,
        iterations: 1,
      },
      baseKey,
      256,
    );
    return base64Encode(new Uint8Array(bits));
  } finally {
    if (ownedPassword) {
      zeroBytes(passwordBytes);
    }
  }
}
