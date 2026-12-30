/** ==============================================================
 * 🏛️ SLH-DSA archive signatures (FIPS 205)
 * ---------------------------------------------------------------
 * Signatures for records that must stay valid for many years. They
 * rest on a hash function alone, not on lattice problems.
 *
 * HOW TO RUN:
 *   import { signArchive } from "@itsaorg/kavacha-pqc/slh";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { slh_dsa_shake_128f, slh_dsa_shake_256f } from "@noble/post-quantum/slh-dsa.js";
import { bytesToBase64Url, zeroize } from "./encoding.js";
import { KavachaPqcError } from "./errors.js";
import { decodeKey, pickVariant, toBytes, withKeyErrors } from "./internal/bytes.js";
import { decodePart, openEnvelope, VERSION } from "./internal/envelope.js";
import type { SlhKeyPair, SlhVariant } from "./types/index.js";

export type { SlhKeyPair, SlhVariant } from "./types/index.js";

const SLHS = {
  "SLH-DSA-SHAKE-128f": slh_dsa_shake_128f,
  "SLH-DSA-SHAKE-256f": slh_dsa_shake_256f,
} as const;
const IDS = {
  "SLH-DSA-SHAKE-128f": "slhdsa-shake128f",
  "SLH-DSA-SHAKE-256f": "slhdsa-shake256f",
} as const;
const PUBLIC_KEY_BYTES = { "SLH-DSA-SHAKE-128f": 32, "SLH-DSA-SHAKE-256f": 64 } as const;
const SECRET_KEY_BYTES = { "SLH-DSA-SHAKE-128f": 64, "SLH-DSA-SHAKE-256f": 128 } as const;
const SIGNATURE_BYTES = { "SLH-DSA-SHAKE-128f": 17_088, "SLH-DSA-SHAKE-256f": 49_856 } as const;

/**
 * Creates an SLH-DSA key pair for `signArchive`.
 *
 * @param variant - `SLH-DSA-SHAKE-128f` (default, NIST category 1) or `SLH-DSA-SHAKE-256f`
 *   (category 5, slower, with signatures of about 66 KB instead of 23 KB).
 */
export function generateSlhKeyPair(variant: SlhVariant = "SLH-DSA-SHAKE-128f"): SlhKeyPair {
  const { publicKey, secretKey } = pickVariant(SLHS, variant).keygen();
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
 * Signs a record for long-term storage: tax invoices, compliance forms, audit logs.
 *
 * Use it when a signature must hold for many years and size and speed matter less. For
 * messages and tokens use `signBytes` and `signToken`, which are far faster and smaller.
 *
 * The new signature is checked before it is returned. That catches a public key passed as
 * the secret key (a 256f public key is as long as a 128f secret key) and computing faults.
 *
 * @param variant - Refuse the key unless it belongs to this variant. Default: that of the key.
 * @returns `kv1.slhdsa-shake128f.<signature>`, or `kv1.slhdsa-shake256f.<signature>`
 */
export function signArchive(
  secretKeyB64: string,
  payload: string | Uint8Array,
  variant?: SlhVariant,
): string {
  const message = toBytes(payload);
  const { key, variant: actual } = decodeKey(secretKeyB64, SECRET_KEY_BYTES, variant);
  try {
    const slh = SLHS[actual];
    // FIPS 205: the second half of a secret key is the public key.
    const publicKey = key.slice(key.length / 2);
    const signature = withKeyErrors(() => slh.sign(message, key));
    if (!slh.verify(signature, message, publicKey)) {
      throw new KavachaPqcError("INVALID_ARGUMENT", "The key is not an SLH-DSA secret key");
    }
    return `${VERSION}.${IDS[actual]}.${bytesToBase64Url(signature)}`;
  } finally {
    zeroize(key);
  }
}

/**
 * Checks a signature of `signArchive`.
 *
 * Returns `false` when the signature does not match. Throws when the input can't be a
 * signature at all: an unknown header, a broken encoding or a key of another variant.
 */
export function verifyArchive(
  publicKeyB64: string,
  payload: string | Uint8Array,
  signatureEnvelope: string,
): boolean {
  const { variant, parts } = openEnvelope(signatureEnvelope, IDS, 1);
  const signature = decodePart(parts[0]);
  if (signature.length !== SIGNATURE_BYTES[variant]) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "The signature has a wrong length");
  }
  const { key } = decodeKey(publicKeyB64, PUBLIC_KEY_BYTES, variant);
  const message = toBytes(payload);
  return withKeyErrors(() => SLHS[variant].verify(signature, message, key));
}
