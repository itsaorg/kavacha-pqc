/** ==============================================================
 * 🧰 Input helpers
 * ---------------------------------------------------------------
 * Turns public inputs into bytes and picks the variant of a key.
 *
 * HOW TO RUN:
 *   internal, not exported from the package
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { isBytes } from "@noble/hashes/utils.js";
import { base64UrlToBytes, utf8ToBytes, zeroize } from "../encoding.js";
import { KavachaPqcError } from "../errors.js";

/** Bytes of a string or a `Uint8Array`. A `Uint8Array` is returned as it is, not copied. */
export function toBytes(data: string | Uint8Array): Uint8Array {
  if (typeof data === "string") {
    return utf8ToBytes(data);
  }
  if (!isBytes(data)) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "Expected a string or a Uint8Array");
  }
  return data;
}

/**
 * Decodes a base64url key and finds the variant that it belongs to by its length.
 * The key decides, so a caller can't sign or seal with one variant and label it as another.
 */
export function decodeKey<V extends string>(
  keyB64: string,
  lengths: Readonly<Record<V, number>>,
  expected?: V,
): { key: Uint8Array; variant: V } {
  if (expected !== undefined && !Object.hasOwn(lengths, expected)) {
    throw new KavachaPqcError("UNSUPPORTED_ALGORITHM", "This algorithm variant is not supported");
  }
  const key = base64UrlToBytes(keyB64);
  const variant = (Object.keys(lengths) as V[]).find((name) => lengths[name] === key.length);
  if (variant === undefined || (expected !== undefined && expected !== variant)) {
    zeroize(key);
    throw new KavachaPqcError(
      "INVALID_KEY_LENGTH",
      expected === undefined
        ? "The key has no supported length"
        : `The key does not have the length of ${expected}`,
    );
  }
  return { key, variant };
}

/** Rejects a variant name that does not exist, also from untyped JavaScript. */
export function pickVariant<T>(table: Readonly<Record<string, T>>, variant: string): T {
  const entry = Object.hasOwn(table, variant) ? table[variant] : undefined;
  if (entry === undefined) {
    throw new KavachaPqcError("UNSUPPORTED_ALGORITHM", "This algorithm variant is not supported");
  }
  return entry;
}

/** Runs a primitive on key material and hides its own error, which can describe the input. */
export function withKeyErrors<T>(run: () => T): T {
  try {
    return run();
  } catch {
    throw new KavachaPqcError("INVALID_ARGUMENT", "The key is malformed");
  }
}
