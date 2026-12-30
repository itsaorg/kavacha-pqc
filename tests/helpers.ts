/** ==============================================================
 * 🧪 Test helpers
 * ---------------------------------------------------------------
 * Flips single bits and checks error codes.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { expect } from "vitest";
import { base64UrlToBytes, bytesToBase64Url, KavachaPqcError } from "../src/index.js";
import type { KavachaPqcErrorCode } from "../src/index.js";

/** Runs a call that must throw a KavachaPqcError, and returns it. */
export async function failure(run: () => unknown): Promise<KavachaPqcError> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(KavachaPqcError);
    return error as KavachaPqcError;
  }
  throw new Error("Expected a KavachaPqcError, but nothing was thrown");
}

export async function expectCode(run: () => unknown, code: KavachaPqcErrorCode): Promise<void> {
  expect((await failure(run)).code).toBe(code);
}

/** Flips one bit of base64url data. Bit 0 is the lowest bit of the first byte. */
export function flipBit(b64: string, bit = 0): string {
  const bytes = base64UrlToBytes(b64);
  const index = Math.floor(bit / 8);
  bytes[index] = (bytes[index] ?? 0) ^ (1 << (bit % 8));
  return bytesToBase64Url(bytes);
}

/** Flips one bit in one dot-separated part of an envelope. */
export function tamper(envelope: string, part: number, bit = 0): string {
  return replacePart(envelope, part, flipBit(envelope.split(".")[part] ?? "", bit));
}

export function replacePart(envelope: string, part: number, value: string): string {
  return envelope
    .split(".")
    .map((text, index) => (index === part ? value : text))
    .join(".");
}
