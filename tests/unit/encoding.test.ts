/** ==============================================================
 * 🧪 Encoding tests
 * ---------------------------------------------------------------
 * Round trips, strict decoding and constant-time comparison.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  bytesToUtf8,
  constantTimeEqual,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from "../../src/encoding.js";
import { expectCode } from "../helpers.js";

describe("utf8", () => {
  it.each(["", "plain", "नमस्ते 🛡️", "\uFEFFkeeps a byte order mark"])("round-trips %j", (text) => {
    expect(bytesToUtf8(utf8ToBytes(text))).toBe(text);
  });

  it("rejects malformed UTF-8 and wrong types", async () => {
    await expectCode(() => bytesToUtf8(Uint8Array.of(0xc3, 0x28)), "INVALID_ARGUMENT");
    await expectCode(() => utf8ToBytes(1 as unknown as string), "INVALID_ARGUMENT");
    await expectCode(() => bytesToUtf8("x" as unknown as Uint8Array), "INVALID_ARGUMENT");
  });
});

describe("base64url", () => {
  it("equals Node's encoder for every length from 0 to 200", () => {
    for (let length = 0; length <= 200; length++) {
      const bytes = randomBytes(length);
      const text = bytesToBase64Url(bytes);
      expect(text).toBe(Buffer.from(bytes).toString("base64url"));
      expect(constantTimeEqual(base64UrlToBytes(text), bytes)).toBe(true);
    }
  });

  it.each(["A", "AAAAA", "AA==", "AA=", "+/AA", "AA A", "AA\n", "AAé", "AA😀", "AB", "AAB"])(
    "rejects %j",
    async (text) => {
      await expectCode(() => base64UrlToBytes(text), "INVALID_ARGUMENT");
    },
  );
});

describe("hex", () => {
  it("round-trips and reads both cases", () => {
    expect(bytesToHex(Uint8Array.of(0, 15, 255))).toBe("000fff");
    expect([...hexToBytes("000FfF")]).toEqual([0, 15, 255]);
    expect(hexToBytes("").length).toBe(0);
  });

  it.each(["0", "zz", "0x12", " 12 "])("rejects %j", async (text) => {
    await expectCode(() => hexToBytes(text), "INVALID_ARGUMENT");
  });
});

describe("constantTimeEqual", () => {
  it("compares content and length", () => {
    expect(constantTimeEqual(new Uint8Array(), new Uint8Array())).toBe(true);
    expect(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2))).toBe(true);
    expect(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 3))).toBe(false);
    expect(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(129, 2))).toBe(false);
    expect(constantTimeEqual(Uint8Array.of(0), new Uint8Array())).toBe(false);
    expect(constantTimeEqual(Uint8Array.of(0), Uint8Array.of(0, 0))).toBe(false);
  });

  it("rejects values that are not bytes", async () => {
    await expectCode(
      () => constantTimeEqual("a" as unknown as Uint8Array, Uint8Array.of(97)),
      "INVALID_ARGUMENT",
    );
  });
});

describe("randomBytes and zeroize", () => {
  it("fills more than one chunk of getRandomValues", () => {
    const bytes = randomBytes(150_000);
    expect(bytes.length).toBe(150_000);
    expect(bytes.subarray(-32).some((byte) => byte !== 0)).toBe(true);
  });

  it.each([-1, 1.5, Number.NaN])("rejects the length %d", async (length) => {
    await expectCode(() => randomBytes(length), "INVALID_ARGUMENT");
  });

  it("wipes every buffer and skips undefined", () => {
    const a = randomBytes(32);
    const b = randomBytes(32);
    zeroize(a, undefined, b);
    expect([...a, ...b].every((byte) => byte === 0)).toBe(true);
  });
});
