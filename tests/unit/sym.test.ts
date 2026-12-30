/** ==============================================================
 * 🧪 Symmetric encryption tests
 * ---------------------------------------------------------------
 * Round trips, tampering, AAD, headers and key derivation.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { createDecipheriv, hkdfSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  decryptSymmetric,
  decryptSymmetricUtf8,
  deriveKey,
  encryptSymmetric,
  randomBytes,
} from "../../src/index.js";
import { expectCode, replacePart, tamper } from "../helpers.js";

const key = randomBytes(32);

describe("encryptSymmetric", () => {
  it("round-trips text, bytes and empty data, each with a fresh IV", async () => {
    const first = await encryptSymmetric(key, "नमस्ते", "row:1");
    const second = await encryptSymmetric(key, "नमस्ते", "row:1");
    expect(first).toMatch(/^kv1\.aes256gcm\.[\w-]{16}\.[\w-]+$/);
    expect(first.split(".")[2]).not.toBe(second.split(".")[2]);
    expect(await decryptSymmetricUtf8(key, first, "row:1")).toBe("नमस्ते");
    const bytes = randomBytes(1000);
    const opened = await decryptSymmetric(key, await encryptSymmetric(key, bytes));
    expect(bytesToHex(opened)).toBe(bytesToHex(bytes));
    expect(await decryptSymmetricUtf8(key, await encryptSymmetric(key, ""))).toBe("");
  });

  it("can be decrypted by OpenSSL", async () => {
    const [, , iv = "", data = ""] = (await encryptSymmetric(key, "hello", "ctx")).split(".");
    const sealed = base64UrlToBytes(data);
    const decipher = createDecipheriv("aes-256-gcm", key, base64UrlToBytes(iv));
    decipher.setAAD(Buffer.from("ctx"));
    decipher.setAuthTag(sealed.subarray(-16));
    const text = Buffer.concat([decipher.update(sealed.subarray(0, -16)), decipher.final()]);
    expect(text.toString()).toBe("hello");
  });

  it("fails on one changed bit, another AAD or another key", async () => {
    const envelope = await encryptSymmetric(key, "secret", "row:1");
    const run =
      (text: string, aad?: string, k = key) =>
      () =>
        decryptSymmetric(k, text, aad);
    await expectCode(run(tamper(envelope, 2), "row:1"), "DECRYPTION_FAILED");
    await expectCode(run(tamper(envelope, 3), "row:1"), "DECRYPTION_FAILED");
    await expectCode(run(envelope, "row:2"), "DECRYPTION_FAILED");
    await expectCode(run(envelope), "DECRYPTION_FAILED");
    await expectCode(run(envelope, "row:1", randomBytes(32)), "DECRYPTION_FAILED");
  });

  it("rejects bad headers, shapes and key lengths", async () => {
    const envelope = await encryptSymmetric(key, "secret");
    const run = (text: string) => () => decryptSymmetric(key, text);
    await expectCode(run(replacePart(envelope, 0, "kv2")), "INVALID_ENVELOPE");
    await expectCode(run(replacePart(envelope, 1, "aes128gcm")), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(replacePart(envelope, 1, "toString")), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(`${envelope}.AA`), "INVALID_ENVELOPE");
    await expectCode(run(replacePart(envelope, 3, "")), "INVALID_ENVELOPE");
    await expectCode(run(replacePart(envelope, 3, "AAAA")), "INVALID_ENVELOPE");
    await expectCode(run(replacePart(envelope, 3, "A=")), "INVALID_ENVELOPE");
    await expectCode(run(replacePart(envelope, 2, "AAAA")), "INVALID_ENVELOPE");
    await expectCode(run(""), "INVALID_ENVELOPE");
    await expectCode(run(undefined as unknown as string), "INVALID_ENVELOPE");
    await expectCode(() => encryptSymmetric(randomBytes(16), "x"), "INVALID_KEY_LENGTH");
    await expectCode(() => encryptSymmetric(key, 5 as unknown as string), "INVALID_ARGUMENT");
  });

  it("does not wipe the key of the caller", async () => {
    const copy = bytesToBase64Url(key);
    await encryptSymmetric(key, "x");
    expect(bytesToBase64Url(key)).toBe(copy);
  });
});

describe("deriveKey", () => {
  it("equals OpenSSL's HKDF-SHA3-512", () => {
    const secret = randomBytes(32);
    const salt = randomBytes(16);
    const hex = (salted: Uint8Array, info: string, length: number) =>
      Buffer.from(hkdfSync("sha3-512", secret, salted, info, length)).toString("hex");
    expect(bytesToHex(deriveKey(secret, "a", salt, 100))).toBe(hex(salt, "a", 100));
    expect(bytesToHex(deriveKey(secret, "a"))).toBe(hex(new Uint8Array(), "a", 32));
    expect(bytesToHex(deriveKey(secret, "a"))).not.toBe(bytesToHex(deriveKey(secret, "b")));
  });

  it("rejects short secrets, empty info and bad lengths", async () => {
    await expectCode(() => deriveKey(randomBytes(31), "a"), "INVALID_KEY_LENGTH");
    await expectCode(() => deriveKey(key, ""), "INVALID_ARGUMENT");
    await expectCode(() => deriveKey(key, "a", undefined, 8), "INVALID_ARGUMENT");
    await expectCode(() => deriveKey(key, "a", undefined, 16_321), "INVALID_ARGUMENT");
  });
});
