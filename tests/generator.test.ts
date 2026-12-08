import { describe, expect, it } from "vitest";
import {
  DEFAULT_PASSPHRASE_WORDS,
  DEFAULT_PASSWORD_LENGTH,
  WORDLIST,
  generatePassphrase,
  generatePassword,
} from "../src/core/generator";

describe("generator", () => {
  describe("generatePassword", () => {
    it("uses default length 20 and includes all enabled character classes", () => {
      const value = generatePassword();
      expect(value).toHaveLength(DEFAULT_PASSWORD_LENGTH);
      expect(value).toMatch(/[A-Z]/);
      expect(value).toMatch(/[a-z]/);
      expect(value).toMatch(/[0-9]/);
      expect(value).toMatch(/[!@#$%^&*]/);
    });

    it("clamps length to 8..128 and honors class toggles", () => {
      expect(generatePassword({ length: 2 })).toHaveLength(8);
      expect(generatePassword({ length: 500 })).toHaveLength(128);

      const digitsOnly = generatePassword({
        length: 24,
        uppercase: false,
        lowercase: false,
        numbers: true,
        special: false,
      });
      expect(digitsOnly).toMatch(/^[0-9]{24}$/);
    });

    it("excludes ambiguous characters when requested", () => {
      for (let i = 0; i < 20; i++) {
        const value = generatePassword({
          length: 64,
          uppercase: true,
          lowercase: true,
          numbers: true,
          special: false,
          excludeAmbiguous: true,
        });
        expect(value).not.toMatch(/[Il1O0]/);
      }
    });

    it("throws when all character classes are disabled", () => {
      expect(() =>
        generatePassword({
          uppercase: false,
          lowercase: false,
          numbers: false,
          special: false,
        }),
      ).toThrow(/at least one character type/i);
    });
  });

  describe("generatePassphrase", () => {
    it("ships a clean wordlist of at least 1024 distinct lowercase words", () => {
      expect(WORDLIST.length).toBeGreaterThanOrEqual(1024);
      expect(new Set(WORDLIST).size).toBe(WORDLIST.length);
    });

    it("honors word count, separator, capitalize, and includeNumber options", () => {
      const defaultPhrase = generatePassphrase();
      const defaultParts = defaultPhrase.split("-");
      expect(defaultParts).toHaveLength(DEFAULT_PASSPHRASE_WORDS);
      expect(defaultParts.every((part) => /^[A-Z][a-z]+\d?$/.test(part))).toBe(true);
      expect(defaultParts.filter((part) => /\d$/.test(part))).toHaveLength(1);

      const plainPhrase = generatePassphrase({
        wordCount: 6,
        separator: "_",
        capitalize: false,
        includeNumber: false,
      });
      const plainParts = plainPhrase.split("_");
      expect(plainParts).toHaveLength(6);
      expect(plainParts.every((part) => /^[a-z]+$/.test(part))).toBe(true);

      expect(generatePassphrase({ wordCount: 1, separator: "." }).split(".")).toHaveLength(3);
      expect(generatePassphrase({ wordCount: 99, separator: " " }).split(" ")).toHaveLength(10);
    });
  });
});
