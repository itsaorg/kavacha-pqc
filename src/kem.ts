/** ==============================================================
 * 📦 ML-KEM envelope encryption (FIPS 203)
 * ---------------------------------------------------------------
 * Encrypts data to a public key: ML-KEM shares a secret,
 * HKDF-SHA3-512 derives a key and AES-256-GCM encrypts.
 *
 * HOW TO RUN:
 *   import { seal, unseal } from "@itsaorg/kavacha-pqc/kem";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { bytesToBase64Url, bytesToUtf8, zeroize } from "./encoding.js";
import { KavachaPqcError } from "./errors.js";
import { aesGcmDecrypt, aesGcmEncrypt } from "./internal/aes-gcm.js";
import { decodeKey, pickVariant, withKeyErrors } from "./internal/bytes.js";
import { decodePart, openEnvelope, VERSION } from "./internal/envelope.js";
import { deriveKey } from "./sym.js";
import type { EncapsulatedSecret, KemKeyPair, KemVariant, SealOptions } from "./types/index.js";

export type { EncapsulatedSecret, KemKeyPair, KemVariant, SealOptions } from "./types/index.js";

const KEMS = { "ML-KEM-768": ml_kem768, "ML-KEM-1024": ml_kem1024 } as const;
const IDS = {
  "ML-KEM-768": "mlkem768-aes256gcm",
  "ML-KEM-1024": "mlkem1024-aes256gcm",
} as const;
const PUBLIC_KEY_BYTES = { "ML-KEM-768": 1184, "ML-KEM-1024": 1568 } as const;
const SECRET_KEY_BYTES = { "ML-KEM-768": 2400, "ML-KEM-1024": 3168 } as const;
const CIPHERTEXT_BYTES = { "ML-KEM-768": 1088, "ML-KEM-1024": 1568 } as const;

function envelopeKey(sharedSecret: Uint8Array, variant: KemVariant): Uint8Array {
  return deriveKey(sharedSecret, `kavacha-pqc/${VERSION}/seal/${IDS[variant]}`);
}

function decapsulate(key: Uint8Array, variant: KemVariant, cipherText: Uint8Array): Uint8Array {
  if (cipherText.length !== CIPHERTEXT_BYTES[variant]) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "The KEM ciphertext has a wrong length");
  }
  return withKeyErrors(() => KEMS[variant].decapsulate(cipherText, key));
}

/**
 * Creates an ML-KEM key pair for `seal` and `encapsulateSecret`.
 *
 * @param variant - `ML-KEM-768` (default, NIST category 3) or `ML-KEM-1024` (category 5).
 */
export function generateKemKeyPair(variant: KemVariant = "ML-KEM-768"): KemKeyPair {
  const { publicKey, secretKey } = pickVariant(KEMS, variant).keygen();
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
 * Encrypts data so that only the owner of the secret key can read it.
 *
 * Use it for database fields, files and messages. Bind the place where the data belongs
 * with `aad`, for example `users:42:pan`, so that a value copied to another row fails.
 * It does not prove who sealed the data: sign it as well when that matters.
 *
 * @returns `kv1.mlkem768-aes256gcm.<kem ciphertext>.<iv>.<ciphertext>`, or `mlkem1024-aes256gcm`
 */
export async function seal(
  recipientPublicKeyB64: string,
  plaintext: string | Uint8Array,
  options: SealOptions = {},
): Promise<string> {
  const { key, variant } = decodeKey(recipientPublicKeyB64, PUBLIC_KEY_BYTES, options.variant);
  let sharedSecret: Uint8Array | undefined;
  let aesKeyBytes: Uint8Array | undefined;
  try {
    const encapsulated = withKeyErrors(() => KEMS[variant].encapsulate(key));
    sharedSecret = encapsulated.sharedSecret;
    aesKeyBytes = envelopeKey(sharedSecret, variant);
    const header = `${VERSION}.${IDS[variant]}.${bytesToBase64Url(encapsulated.cipherText)}`;
    return `${header}.${await aesGcmEncrypt(aesKeyBytes, plaintext, options.aad)}`;
  } finally {
    zeroize(sharedSecret, aesKeyBytes);
  }
}

/**
 * Decrypts an envelope of `seal`.
 *
 * Throws `DECRYPTION_FAILED` when the key, the `aad` or any bit of the data differs, and
 * `INVALID_KEY_LENGTH` when the key belongs to another variant than the envelope names.
 */
export async function unseal(
  recipientSecretKeyB64: string,
  envelope: string,
  aad?: string | Uint8Array,
): Promise<Uint8Array> {
  const { variant, parts } = openEnvelope(envelope, IDS, 3);
  const cipherText = decodePart(parts[0]);
  const { key } = decodeKey(recipientSecretKeyB64, SECRET_KEY_BYTES, variant);
  let sharedSecret: Uint8Array | undefined;
  let aesKeyBytes: Uint8Array | undefined;
  try {
    sharedSecret = decapsulate(key, variant, cipherText);
    aesKeyBytes = envelopeKey(sharedSecret, variant);
    return await aesGcmDecrypt(aesKeyBytes, parts[1], parts[2], aad);
  } finally {
    zeroize(key, sharedSecret, aesKeyBytes);
  }
}

/** `unseal` for text. */
export async function unsealUtf8(
  recipientSecretKeyB64: string,
  envelope: string,
  aad?: string | Uint8Array,
): Promise<string> {
  return bytesToUtf8(await unseal(recipientSecretKeyB64, envelope, aad));
}

/**
 * Low level: shares a secret with the owner of a public key, for example to agree on a
 * session key over a WebRTC DataChannel. Pass the secret to `deriveKey`, then wipe it.
 *
 * ML-KEM alone does not prove who is on the other side. Sign the public key and the
 * ciphertext with `signBytes`, or an attacker in the middle can swap them.
 */
export function encapsulateSecret(publicKeyB64: string): EncapsulatedSecret {
  const { key, variant } = decodeKey(publicKeyB64, PUBLIC_KEY_BYTES);
  const { cipherText, sharedSecret } = withKeyErrors(() => KEMS[variant].encapsulate(key));
  return { variant, sharedSecret, kemCipherTextB64: bytesToBase64Url(cipherText) };
}

/**
 * Low level: gets the shared secret back.
 *
 * A wrong key or a changed ciphertext of the right length does not throw. By design of
 * ML-KEM it returns another, random-looking secret, and the first decryption fails.
 */
export function decapsulateSecret(secretKeyB64: string, kemCipherTextB64: string): Uint8Array {
  const { key, variant } = decodeKey(secretKeyB64, SECRET_KEY_BYTES);
  try {
    return decapsulate(key, variant, decodePart(kemCipherTextB64));
  } finally {
    zeroize(key);
  }
}
