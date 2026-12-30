/** ==============================================================
 * 🧪 Hash, password and OTP tests
 * ---------------------------------------------------------------
 * Checks against OpenSSL, wrong peppers, cost limits and the spread
 * of one-time passwords.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { argon2Sync, createHash, createHmac } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  base64UrlToBytes,
  bytesToHex,
  deriveShake256,
  generateOtp,
  hashOtp,
  hashPassword,
  hashQuantumSafe,
  hmacSha3_512,
  randomBytes,
  verifyOtp,
  verifyPassword,
} from "../../src/index.js";
import { expectCode } from "../helpers.js";

const pepper = "p".repeat(32);
const otherPepper = "q".repeat(32);

describe("SHA-3", () => {
  it("equals OpenSSL", () => {
    const data = randomBytes(1000);
    const digest = createHash("sha3-512").update(data);
    expect(hashQuantumSafe(data, "base64url")).toBe(digest.copy().digest("base64url"));
    expect(hashQuantumSafe(data)).toBe(digest.digest("hex"));
    const shake = createHash("shake256", { outputLength: 99 }).update(data).digest("hex");
    expect(bytesToHex(deriveShake256(data, 99))).toBe(shake);
    const key = randomBytes(32);
    const mac = createHmac("sha3-512", key).update("entry").digest("hex");
    expect(hmacSha3_512(key, "entry")).toBe(mac);
  });

  it("gives the published SHA3-512 digest of an empty message", () => {
    expect(hashQuantumSafe("")).toMatch(
      /^a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6/,
    );
  });

  it("rejects short outputs and short keys", async () => {
    await expectCode(() => deriveShake256("x", 31), "INVALID_ARGUMENT");
    await expectCode(() => deriveShake256("x", 1.5), "INVALID_ARGUMENT");
    await expectCode(() => hmacSha3_512(new Uint8Array(31), "x"), "INVALID_KEY_LENGTH");
  });
});

describe("passwords", { timeout: 30_000 }, () => {
  it("accepts the right password only, and salts each hash", async () => {
    const hash = await hashPassword("correct horse");
    expect(hash).toMatch(/^\$kv1-argon2id\$m=19456,t=2,p=1\$[\w-]{22}\$[\w-]{43}$/);
    expect(await verifyPassword("correct horse", hash)).toBe(true);
    expect(await verifyPassword("correct horsf", hash)).toBe(false);
    expect(await verifyPassword("", hash)).toBe(false);
    expect(await hashPassword("correct horse")).not.toBe(hash);
  });

  it("needs the same pepper", async () => {
    const hash = await hashPassword("pw", pepper);
    expect(await verifyPassword("pw", hash, pepper)).toBe(true);
    expect(await verifyPassword("pw", hash, otherPepper)).toBe(false);
    expect(await verifyPassword("pw", hash)).toBe(false);
    await expectCode(() => hashPassword("pw", ""), "INVALID_KEY_LENGTH");
  });

  it("equals OpenSSL's Argon2id, with the pepper as its secret", async () => {
    const hash = await hashPassword("pw", pepper, { m: 7168, t: 5, p: 2 });
    const [, , settings, salt = "", tag = ""] = hash.split("$");
    expect(settings).toBe("m=7168,t=5,p=2");
    const expected = argon2Sync("argon2id", {
      message: "pw",
      nonce: base64UrlToBytes(salt),
      secret: pepper,
      memory: 7168,
      passes: 5,
      parallelism: 2,
      tagLength: 32,
    });
    expect(bytesToHex(base64UrlToBytes(tag))).toBe(expected.toString("hex"));
  });

  it("refuses costs below OWASP's list or above the limits", async () => {
    for (const params of [{ m: 1024 }, { t: 1 }, { m: 262_145 }, { t: 21 }, { p: 17 }, { p: 0 }]) {
      await expectCode(() => hashPassword("pw", undefined, params), "INVALID_ARGUMENT");
    }
    await expectCode(() => hashPassword("pw", undefined, { m: 19_456.5 }), "INVALID_ARGUMENT");
  });

  it("throws on stored text that is not a hash", async () => {
    const salt = "A".repeat(22);
    const tag = "A".repeat(43);
    const run = (text: string) => () => verifyPassword("pw", text);
    await expectCode(run(""), "INVALID_ENVELOPE");
    await expectCode(run(`$argon2id$v=19$m=19456,t=2,p=1$${salt}$${tag}`), "INVALID_ENVELOPE");
    await expectCode(run(`$kv1-argon2id$m=019456,t=2,p=1$${salt}$${tag}`), "INVALID_ENVELOPE");
    await expectCode(run(`$kv1-argon2id$m=8,t=1,p=1$${salt}$${tag}`), "INVALID_ARGUMENT");
    await expectCode(run(`$kv1-argon2id$m=9999999,t=99,p=1$${salt}$${tag}`), "INVALID_ARGUMENT");
  });
});

describe("one-time passwords", () => {
  afterEach(() => vi.restoreAllMocks());

  it("have the asked length and evenly spread digits", () => {
    expect(generateOtp()).toMatch(/^\d{6}$/);
    expect(generateOtp(12)).toMatch(/^\d{12}$/);
    const counts = new Array<number>(10).fill(0);
    for (let i = 0; i < 10_000; i++) {
      for (const digit of generateOtp(10)) {
        counts[Number(digit)] = (counts[Number(digit)] ?? 0) + 1;
      }
    }
    // 100,000 digits: 10,000 of each, with a standard deviation of 95. The limit is 6 of them.
    for (const count of counts) {
      expect(Math.abs(count - 10_000)).toBeLessThan(570);
    }
  });

  it("throw away the bytes 250 to 255, which would favour low digits", () => {
    const supply = [250, 255, 249, 251, 0, 9, 10, 252, 123, 254, 7, 253];
    vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(((array: Uint8Array) => {
      array.forEach((_, index) => (array[index] = supply.shift() ?? 1));
      return array;
    }) as never);
    expect(generateOtp()).toBe("909037");
  });

  it.each([5, 13, 6.5, Number.NaN])("refuse %d digits", async (digits) => {
    await expectCode(() => generateOtp(digits), "INVALID_ARGUMENT");
  });

  it("match only the same code, context and pepper", () => {
    const hash = hashOtp("123456", "login:42", pepper);
    expect(hash).toMatch(/^[0-9a-f]{128}$/);
    expect(verifyOtp("123456", hash, "login:42", pepper)).toBe(true);
    expect(verifyOtp("123457", hash, "login:42", pepper)).toBe(false);
    expect(verifyOtp("123456", hash, "login:43", pepper)).toBe(false);
    expect(verifyOtp("123456", hash, "login:42", otherPepper)).toBe(false);
    expect(verifyOtp("23456", hash, "login:421", pepper)).toBe(false);
  });

  it("keep the context and the code apart", () => {
    expect(hashOtp("23456", "login:1", pepper)).not.toBe(hashOtp("123456", "login:", pepper));
  });

  it("need a real pepper and a real stored value", async () => {
    await expectCode(() => hashOtp("123456", "login:42", "short"), "INVALID_KEY_LENGTH");
    await expectCode(() => verifyOtp("123456", "nope", "login:42", pepper), "INVALID_ARGUMENT");
  });
});
