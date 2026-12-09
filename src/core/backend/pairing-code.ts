function defaultRandomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(bytes);
  return bytes;
}

export function generatePairingCode(
  randomBytes: (length: number) => Uint8Array = defaultRandomBytes,
): string {
  const limit = 4_294_000_000;
  for (;;) {
    const raw = randomBytes(4);
    const value =
      ((raw[0]! << 24) | (raw[1]! << 16) | (raw[2]! << 8) | raw[3]!) >>> 0;
    if (value < limit) {
      return String(value % 1_000_000).padStart(6, "0");
    }
  }
}
