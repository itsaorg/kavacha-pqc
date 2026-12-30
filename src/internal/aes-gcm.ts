/** ==============================================================
 * 🔒 AES-256-GCM
 * ---------------------------------------------------------------
 * AES-256-GCM through WebCrypto, shared by sym.ts and kem.ts.
 *
 * HOW TO RUN:
 *   internal, not exported from the package
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { bytesToBase64Url, randomBytes } from "../encoding.js";
import { KavachaPqcError } from "../errors.js";
import { toBytes } from "./bytes.js";
import { decodePart } from "./envelope.js";

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

/** WebCrypto's types want a view on an ArrayBuffer. It rejects a shared buffer by itself. */
const view = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => bytes as Uint8Array<ArrayBuffer>;

async function importKey(key32: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  if (toBytes(key32).length !== KEY_BYTES) {
    throw new KavachaPqcError("INVALID_KEY_LENGTH", "AES-256-GCM needs a key of 32 bytes");
  }
  return globalThis.crypto.subtle.importKey("raw", view(key32), "AES-GCM", false, [usage]);
}

function algorithm(iv: Uint8Array, aad: string | Uint8Array | undefined): AesGcmParams {
  return {
    name: "AES-GCM",
    iv: view(iv),
    additionalData: view(toBytes(aad ?? "")),
    tagLength: TAG_BYTES * 8,
  };
}

/** Encrypts with a fresh random IV. Returns `<iv>.<ciphertext and tag>` in base64url. */
export async function aesGcmEncrypt(
  key32: Uint8Array,
  plaintext: string | Uint8Array,
  aad: string | Uint8Array | undefined,
): Promise<string> {
  const data = view(toBytes(plaintext));
  const iv = randomBytes(IV_BYTES);
  const params = algorithm(iv, aad);
  const key = await importKey(key32, "encrypt");
  const sealed = await globalThis.crypto.subtle.encrypt(params, key, data);
  return `${bytesToBase64Url(iv)}.${bytesToBase64Url(new Uint8Array(sealed))}`;
}

/** Decrypts. A wrong key, IV, ciphertext, tag or AAD gives the same `DECRYPTION_FAILED`. */
export async function aesGcmDecrypt(
  key32: Uint8Array,
  ivB64: string | undefined,
  ciphertextB64: string | undefined,
  aad: string | Uint8Array | undefined,
): Promise<Uint8Array> {
  const iv = decodePart(ivB64);
  const ciphertext = decodePart(ciphertextB64);
  if (iv.length !== IV_BYTES || ciphertext.length < TAG_BYTES) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "The IV or the ciphertext has a wrong length");
  }
  const params = algorithm(iv, aad);
  const key = await importKey(key32, "decrypt");
  try {
    return new Uint8Array(await globalThis.crypto.subtle.decrypt(params, key, view(ciphertext)));
  } catch {
    throw new KavachaPqcError("DECRYPTION_FAILED", "The data could not be decrypted");
  }
}
