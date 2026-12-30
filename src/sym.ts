/** ==============================================================
 * 🔑 Symmetric encryption and key derivation
 * ---------------------------------------------------------------
 * AES-256-GCM for data under a key that you already share, and
 * HKDF-SHA3-512 to derive such a key.
 *
 * HOW TO RUN:
 *   import { encryptSymmetric } from "@itsaorg/kavacha-pqc/sym";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { hkdf } from "@noble/hashes/hkdf.js";
import { sha3_512 } from "@noble/hashes/sha3.js";
import { bytesToUtf8, utf8ToBytes } from "./encoding.js";
import { KavachaPqcError } from "./errors.js";
import { aesGcmDecrypt, aesGcmEncrypt } from "./internal/aes-gcm.js";
import { toBytes } from "./internal/bytes.js";
import { openEnvelope, VERSION } from "./internal/envelope.js";

const IDS = { "AES-256-GCM": "aes256gcm" } as const;

/** HKDF can give at most 255 blocks of the hash. */
const MAX_DERIVED_BYTES = 255 * 64;

/**
 * Derives a key with HKDF-SHA3-512.
 *
 * Use it on secrets with full entropy, such as an ML-KEM shared secret. It is not a
 * password hash: use `hashPassword` for passwords.
 *
 * @param sharedSecret - At least 32 secret bytes.
 * @param info - What the key is for. Another `info` gives an unrelated key.
 * @param salt - Optional, not secret.
 * @param length - Bytes to derive, 16 to 16320. Default 32.
 * @returns The key. Wipe it with `zeroize` after use.
 */
export function deriveKey(
  sharedSecret: Uint8Array,
  info: string,
  salt?: Uint8Array,
  length = 32,
): Uint8Array {
  if (toBytes(sharedSecret).length < 32) {
    throw new KavachaPqcError("INVALID_KEY_LENGTH", "The shared secret needs at least 32 bytes");
  }
  if (info === "") {
    throw new KavachaPqcError("INVALID_ARGUMENT", "Say in info what the key is for");
  }
  if (!Number.isInteger(length) || length < 16 || length > MAX_DERIVED_BYTES) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "The length must be 16 to 16320 bytes");
  }
  const saltBytes = salt === undefined ? undefined : toBytes(salt);
  return hkdf(sha3_512, sharedSecret, saltBytes, utf8ToBytes(info), length);
}

/**
 * Encrypts with AES-256-GCM and a fresh random 96-bit IV.
 *
 * Use it when both sides already have the same 32-byte key. Replace the key before
 * 2^32 messages, the limit for random IVs. `seal` has no such limit, because each call
 * has its own key.
 *
 * @param aad - Context that must be the same when decrypting. Authenticated, not encrypted.
 * @returns `kv1.aes256gcm.<iv>.<ciphertext>`
 */
export async function encryptSymmetric(
  key32: Uint8Array,
  plaintext: string | Uint8Array,
  aad?: string | Uint8Array,
): Promise<string> {
  return `${VERSION}.${IDS["AES-256-GCM"]}.${await aesGcmEncrypt(key32, plaintext, aad)}`;
}

/** Decrypts an envelope of `encryptSymmetric`. Throws `DECRYPTION_FAILED` when anything differs. */
export async function decryptSymmetric(
  key32: Uint8Array,
  envelope: string,
  aad?: string | Uint8Array,
): Promise<Uint8Array> {
  const { parts } = openEnvelope(envelope, IDS, 2);
  return aesGcmDecrypt(key32, parts[0], parts[1], aad);
}

/** `decryptSymmetric` for text. */
export async function decryptSymmetricUtf8(
  key32: Uint8Array,
  envelope: string,
  aad?: string | Uint8Array,
): Promise<string> {
  return bytesToUtf8(await decryptSymmetric(key32, envelope, aad));
}
