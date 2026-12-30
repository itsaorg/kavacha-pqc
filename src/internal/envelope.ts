/** ==============================================================
 * ✉️ Wire envelopes
 * ---------------------------------------------------------------
 * Reads the versioned header before any cryptography runs.
 *
 * HOW TO RUN:
 *   internal, not exported from the package
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { base64UrlToBytes } from "../encoding.js";
import { KavachaPqcError } from "../errors.js";

/** Version prefix of every envelope. */
export const VERSION = "kv1";

/**
 * Splits `kv1.<alg>.<part>...` and returns the variant and the text parts.
 * Order matters: version first, then algorithm, then shape. Nothing is decoded before that.
 */
export function openEnvelope<V extends string>(
  envelope: string,
  ids: Readonly<Record<V, string>>,
  partCount: number,
): { variant: V; parts: string[] } {
  if (typeof envelope !== "string") {
    throw new KavachaPqcError("INVALID_ENVELOPE", "The envelope is not a string");
  }
  const [version, id, ...parts] = envelope.split(".");
  if (version !== VERSION || id === undefined) {
    throw new KavachaPqcError("INVALID_ENVELOPE", `The envelope does not start with ${VERSION}`);
  }
  const variant = (Object.keys(ids) as V[]).find((name) => ids[name] === id);
  if (variant === undefined) {
    throw new KavachaPqcError("UNSUPPORTED_ALGORITHM", "The envelope names another algorithm");
  }
  if (parts.length !== partCount || parts.includes("")) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "The envelope has the wrong number of parts");
  }
  return { variant, parts };
}

/** Decodes one part of an envelope. */
export function decodePart(part: string | undefined): Uint8Array {
  try {
    return base64UrlToBytes(part ?? "");
  } catch {
    throw new KavachaPqcError("INVALID_ENVELOPE", "A part of the envelope is not base64url");
  }
}
