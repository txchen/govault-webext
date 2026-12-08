import { describe, expect, it } from "vitest";
import { generateTotp, generateTotpFromRaw, parseTotp } from "../src/core/totp";

const RFC_SHA1_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC_SHA256_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const RFC_SHA512_SECRET =
  "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

describe("TOTP (RFC 6238 and Steam Guard)", () => {
  it("Vector 9: matches RFC 6238 SHA-1 8-digit test vectors", async () => {
    const cfg = parseTotp(
      `otpauth://totp/RFC6238?secret=${RFC_SHA1_SECRET}&algorithm=SHA1&digits=8&period=30`,
    );

    const cases: Array<[number, string]> = [
      [59, "94287082"],
      [1111111109, "07081804"],
      [1234567890, "89005924"],
      [2000000000, "69279037"],
    ];

    for (const [sec, expected] of cases) {
      const result = await generateTotp(cfg, sec * 1000);
      expect(result.code).toBe(expected);
      expect(result.period).toBe(30);
      expect(result.expiresAt).toBe((Math.floor(sec / 30) + 1) * 30);
      expect(result.remainingSeconds).toBe(result.expiresAt - sec);
    }
  });

  it("matches RFC 6238 SHA-256 and SHA-512 test vectors", async () => {
    const sha256Cfg = parseTotp(
      `otpauth://totp/RFC256?secret=${RFC_SHA256_SECRET}&algorithm=SHA256&digits=8&period=30`,
    );
    expect((await generateTotp(sha256Cfg, 59_000)).code).toBe("46119246");
    expect((await generateTotp(sha256Cfg, 1111111109_000)).code).toBe("68084774");
    expect((await generateTotp(sha256Cfg, 1234567890_000)).code).toBe("91819424");

    const sha512Cfg = parseTotp(
      `otpauth://totp/RFC512?secret=${RFC_SHA512_SECRET}&algorithm=SHA512&digits=8&period=30`,
    );
    expect((await generateTotp(sha512Cfg, 59_000)).code).toBe("90693936");
    expect((await generateTotp(sha512Cfg, 1111111109_000)).code).toBe("25091201");
    expect((await generateTotp(sha512Cfg, 1234567890_000)).code).toBe("93441116");
  });

  it("parses bare Base32 with spaces, lowercase, and missing padding, plus otpauth URIs", async () => {
    const bare = parseTotp("jbsw y3dp ehpk 3pxp");
    expect(bare.algorithm).toBe("SHA1");
    expect(bare.digits).toBe(6);
    expect(bare.period).toBe(30);
    expect(bare.steam).toBe(false);

    const padded = parseTotp("JBSWY3DPEHPK3PXP====");
    expect(padded.secret).toEqual(bare.secret);

    const uri = parseTotp(
      "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=6&period=30",
    );
    expect(uri.algorithm).toBe("SHA256");
    expect(uri.digits).toBe(6);
    expect(uri.period).toBe(30);
    expect(uri.secret).toEqual(bare.secret);

    const customPeriod = parseTotp(`otpauth://totp/Custom?secret=${RFC_SHA1_SECRET}&period=60`);
    const res = await generateTotp(customPeriod, 125_000);
    expect(res.period).toBe(60);
    expect(res.expiresAt).toBe(180);
    expect(res.remainingSeconds).toBe(55);
  });

  it("generates 5-character Steam Guard codes for steam:// and encoder=steam URIs", async () => {
    const steamCfg = parseTotp(`steam://${RFC_SHA1_SECRET}`);
    expect(steamCfg.steam).toBe(true);
    expect(steamCfg.digits).toBe(5);
    expect(steamCfg.period).toBe(30);

    const result = await generateTotp(steamCfg, 59_000);
    expect(result.code).toBe("PV9M4");
    expect(result.code).toMatch(/^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);

    const encodedUriResult = await generateTotpFromRaw(
      `otpauth://totp/Steam?secret=${RFC_SHA1_SECRET}&encoder=steam`,
      59_000,
    );
    expect(encodedUriResult.code).toBe("PV9M4");
  });

  it("rejects invalid secrets and unsupported otpauth types", () => {
    expect(() => parseTotp("")).toThrow();
    expect(() => parseTotp("not!valid!base32")).toThrow();
    expect(() => parseTotp("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP")).toThrow();
    expect(() => parseTotp("otpauth://totp/Test?algorithm=MD5&secret=JBSWY3DPEHPK3PXP")).toThrow();
  });
});
