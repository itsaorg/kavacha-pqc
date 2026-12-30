/** ==============================================================
 * ✍️ ML-DSA core
 * ---------------------------------------------------------------
 * Signing and checking, shared by dsa.ts and token.ts. The FIPS 204
 * context keeps their signatures apart.
 *
 * HOW TO RUN:
 *   internal, not exported from the package
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { bytesToBase64Url, zeroize } from "../encoding.js";
import { KavachaPqcError } from "../errors.js";
import type { DsaVariant } from "../types/index.js";
import { decodeKey, withKeyErrors } from "./bytes.js";

export const DSAS = { "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 } as const;
export const DSA_IDS = { "ML-DSA-65": "mldsa65", "ML-DSA-87": "mldsa87" } as const;

const PUBLIC_KEY_BYTES = { "ML-DSA-65": 1952, "ML-DSA-87": 2592 } as const;
const SECRET_KEY_BYTES = { "ML-DSA-65": 4032, "ML-DSA-87": 4896 } as const;
const SIGNATURE_BYTES = { "ML-DSA-65": 3309, "ML-DSA-87": 4627 } as const;

/** Signs the message that `message` builds once the variant of the key is known. */
export function mlDsaSign(
  secretKeyB64: string,
  message: (variant: DsaVariant) => Uint8Array,
  expected?: DsaVariant,
  context: Uint8Array = new Uint8Array(),
): { variant: DsaVariant; signatureB64: string } {
  const { key, variant } = decodeKey(secretKeyB64, SECRET_KEY_BYTES, expected);
  try {
    const bytes = message(variant);
    const signature = withKeyErrors(() => DSAS[variant].sign(bytes, key, { context }));
    return { variant, signatureB64: bytesToBase64Url(signature) };
  } finally {
    zeroize(key);
  }
}

/** Checks a signature with a public key that must belong to `variant`. */
export function mlDsaVerify(
  publicKeyB64: string,
  message: Uint8Array,
  signature: Uint8Array,
  variant: DsaVariant,
  context: Uint8Array = new Uint8Array(),
): boolean {
  if (signature.length !== SIGNATURE_BYTES[variant]) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "The signature has a wrong length");
  }
  const { key } = decodeKey(publicKeyB64, PUBLIC_KEY_BYTES, variant);
  return withKeyErrors(() => DSAS[variant].verify(signature, message, key, { context }));
}
