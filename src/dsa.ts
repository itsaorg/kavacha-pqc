/** ==============================================================
 * ✍️ ML-DSA signatures (FIPS 204)
 * ---------------------------------------------------------------
 * General signatures: fast, and small enough for messages.
 *
 * HOW TO RUN:
 *   import { signBytes, verifyBytes } from "@itsaorg/kavacha-pqc/dsa";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { bytesToBase64Url, zeroize } from "./encoding.js";
import { KavachaPqcError } from "./errors.js";
import { pickVariant, toBytes } from "./internal/bytes.js";
import { decodePart, openEnvelope, VERSION } from "./internal/envelope.js";
import { DSA_IDS, DSAS, mlDsaSign, mlDsaVerify } from "./internal/ml-dsa.js";
import type { DsaKeyPair, DsaVariant } from "./types/index.js";

export type { DsaKeyPair, DsaVariant } from "./types/index.js";

/**
 * Creates an ML-DSA key pair for `signBytes` and `signToken`.
 *
 * @param variant - `ML-DSA-65` (default, NIST category 3) or `ML-DSA-87` (category 5).
 */
export function generateDsaKeyPair(variant: DsaVariant = "ML-DSA-65"): DsaKeyPair {
  const { publicKey, secretKey } = pickVariant(DSAS, variant).keygen();
  try {
    return {
      variant,
      publicKeyB64: bytesToBase64Url(publicKey),
      secretKeyB64: bytesToBase64Url(secretKey),
    };
  } finally {
    zeroize(secretKey);
  }
}

/**
 * Signs a message with ML-DSA and returns a detached signature.
 *
 * Use it for messages, webhooks and releases. Signing is hedged: it mixes in fresh random
 * bytes, as FIPS 204 recommends, so two signatures of one message differ.
 *
 * @param variant - Refuse the key unless it belongs to this variant. Default: that of the key.
 * @returns `kv1.mldsa65.<signature>`, or `kv1.mldsa87.<signature>`
 */
export function signBytes(
  secretKeyB64: string,
  message: string | Uint8Array,
  variant?: DsaVariant,
): string {
  const signed = mlDsaSign(secretKeyB64, () => toBytes(message), variant);
  return `${VERSION}.${DSA_IDS[signed.variant]}.${signed.signatureB64}`;
}

/**
 * Checks a signature of `signBytes`.
 *
 * Returns `false` when the signature does not match. Throws when the input can't be a
 * signature at all: an unknown header, a broken encoding or a key of another variant.
 *
 * @param variant - Accept only this variant.
 */
export function verifyBytes(
  publicKeyB64: string,
  message: string | Uint8Array,
  signatureB64: string,
  variant?: DsaVariant,
): boolean {
  const opened = openEnvelope(signatureB64, DSA_IDS, 1);
  if (variant !== undefined && variant !== opened.variant) {
    throw new KavachaPqcError("UNSUPPORTED_ALGORITHM", "The signature has another variant");
  }
  const signature = decodePart(opened.parts[0]);
  return mlDsaVerify(publicKeyB64, toBytes(message), signature, opened.variant);
}
