/** ==============================================================
 * 🧮 Hashes, MACs, passwords and OTPs
 * ---------------------------------------------------------------
 * SHA3-512, SHAKE256 and HMAC-SHA3-512 (FIPS 202), and Argon2id
 * (RFC 9106) for passwords.
 *
 * HOW TO RUN:
 *   import { hashPassword } from "@itsaorg/kavacha-pqc/hash";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { argon2idAsync } from "@noble/hashes/argon2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha3_512, shake256 } from "@noble/hashes/sha3.js";
import {
  bytesToBase64Url,
  bytesToHex,
  constantTimeEqual,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from "./encoding.js";
import { KavachaPqcError } from "./errors.js";
import { toBytes } from "./internal/bytes.js";
import { decodePart, VERSION } from "./internal/envelope.js";
import type { DigestEncoding, PasswordHashParams } from "./types/index.js";

export type { DigestEncoding, PasswordHashParams } from "./types/index.js";

/** Shortest MAC key and pepper: 32 bytes. */
const MIN_SECRET_BYTES = 32;
const SALT_BYTES = 16;
const PASSWORD_HASH_BYTES = 32;
/** OWASP's cheapest Argon2id settings: m=7168 with t=5. Its other settings cost a little more. */
const MIN_MEMORY_KIB = 7168;
const MIN_COST = 7168 * 5;
/** Upper limits, so that a planted hash can't make a server work for minutes. */
const MAX_MEMORY_KIB = 262_144;
const MAX_PASSES = 20;
const MAX_LANES = 16;
const PASSWORD_HASH =
  /^\$kv1-argon2id\$m=([1-9]\d{0,6}),t=([1-9]\d?),p=([1-9]\d?)\$([\w-]{22})\$([\w-]{43})$/;

function secretBytes(secret: string | Uint8Array, name: string): Uint8Array {
  const bytes = toBytes(secret);
  if (bytes.length < MIN_SECRET_BYTES) {
    throw new KavachaPqcError("INVALID_KEY_LENGTH", `The ${name} needs at least 32 bytes`);
  }
  return bytes;
}

/**
 * SHA3-512 of data, for fingerprints and integrity checks. Not for passwords.
 *
 * Collisions cost 2^256 steps on a classical computer, and preimages 2^256 on a quantum one.
 *
 * @param encoding - `hex` (default) or `base64url`.
 */
export function hashQuantumSafe(
  data: string | Uint8Array,
  encoding: DigestEncoding = "hex",
): string {
  const digest = sha3_512(toBytes(data));
  return encoding === "base64url" ? bytesToBase64Url(digest) : bytesToHex(digest);
}

/** SHAKE256 with an output of your choice, from 32 bytes (full strength) to 1 MiB. */
export function deriveShake256(data: string | Uint8Array, outputBytes: number): Uint8Array {
  if (!Number.isInteger(outputBytes) || outputBytes < 32 || outputBytes > 1_048_576) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "outputBytes must be 32 to 1048576");
  }
  return shake256(toBytes(data), { dkLen: outputBytes });
}

/**
 * HMAC-SHA3-512 as hex, for example to chain the entries of an audit log.
 * Compare two MACs with `constantTimeEqual`, not with `===`.
 *
 * @param key - At least 32 secret bytes.
 */
export function hmacSha3_512(key: Uint8Array, data: string | Uint8Array): string {
  return bytesToHex(hmac(sha3_512, secretBytes(key, "key"), toBytes(data)));
}

function checkedParams(params: PasswordHashParams): { m: number; t: number; p: number } {
  const { m = 19_456, t = 2, p = 1 } = params;
  const inRange =
    [m, t, p].every((value) => Number.isInteger(value) && value >= 1) &&
    m >= MIN_MEMORY_KIB &&
    m * t >= MIN_COST &&
    m <= MAX_MEMORY_KIB &&
    t <= MAX_PASSES &&
    p <= MAX_LANES;
  if (!inRange) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "The Argon2id cost is too low or too high");
  }
  return { m, t, p };
}

async function argon2(
  password: string,
  pepper: string | undefined,
  salt: Uint8Array,
  params: { m: number; t: number; p: number },
): Promise<Uint8Array> {
  const key = pepper === undefined ? undefined : secretBytes(pepper, "pepper");
  const passwordBytes = utf8ToBytes(password);
  try {
    return await argon2idAsync(passwordBytes, salt, {
      ...params,
      dkLen: PASSWORD_HASH_BYTES,
      ...(key === undefined ? {} : { key }),
    });
  } finally {
    zeroize(passwordBytes, key);
  }
}

/**
 * Hashes a password with Argon2id and a random 16-byte salt.
 *
 * The default cost (19 MiB, 2 passes, 1 lane) is an OWASP minimum. Lower costs than OWASP's
 * list are refused. Raise `m` where you have the memory and the time.
 *
 * @param pepper - Optional server secret of at least 32 bytes, kept outside the database.
 *   It is Argon2's own secret input. Without it nobody can check the hash.
 * @returns `$kv1-argon2id$m=19456,t=2,p=1$<salt>$<hash>`
 */
export async function hashPassword(
  password: string,
  pepper?: string,
  params: PasswordHashParams = {},
): Promise<string> {
  const cost = checkedParams(params);
  const salt = randomBytes(SALT_BYTES);
  const hash = await argon2(password, pepper, salt, cost);
  try {
    const settings = `m=${String(cost.m)},t=${String(cost.t)},p=${String(cost.p)}`;
    return `$${VERSION}-argon2id$${settings}$${bytesToBase64Url(salt)}$${bytesToBase64Url(hash)}`;
  } finally {
    zeroize(hash);
  }
}

/**
 * Checks a password against a hash of `hashPassword`.
 *
 * Returns `false` for a wrong password or pepper. Throws `INVALID_ENVELOPE` when the stored
 * text is not such a hash, which points to a broken database value.
 */
export async function verifyPassword(
  password: string,
  encodedHash: string,
  pepper?: string,
): Promise<boolean> {
  const match = PASSWORD_HASH.exec(encodedHash);
  if (match === null) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "This is not a kv1-argon2id hash");
  }
  const params = checkedParams({ m: Number(match[1]), t: Number(match[2]), p: Number(match[3]) });
  const salt = decodePart(match[4]);
  const expected = decodePart(match[5]);
  const actual = await argon2(password, pepper, salt, params);
  try {
    return constantTimeEqual(actual, expected);
  } finally {
    zeroize(actual);
  }
}

/** Creates a one-time password. Every code is equally likely. @param digits - 6 to 12. */
export function generateOtp(digits = 6): string {
  if (!Number.isInteger(digits) || digits < 6 || digits > 12) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "digits must be 6 to 12");
  }
  let otp = "";
  while (otp.length < digits) {
    for (const byte of randomBytes(digits)) {
      // 250 is the largest multiple of 10 in a byte. Keeping 250 to 255 would favour 0 to 5.
      if (byte < 250 && otp.length < digits) {
        otp += String(byte % 10);
      }
    }
  }
  return otp;
}

/**
 * MAC of a one-time password, so that the database never holds the code itself.
 *
 * @param contextId - What the code is for, such as `login:user-42`. It works nowhere else.
 * @param pepper - Server secret of at least 32 bytes, kept outside the database. All the
 *   protection comes from it: a code of 6 digits has only a million values.
 */
export function hashOtp(otp: string, contextId: string, pepper: string): string {
  const key = secretBytes(pepper, "pepper");
  try {
    const context = utf8ToBytes(contextId);
    // The length keeps ("a", "12") apart from ("a1", "2").
    const label = `kavacha-pqc/${VERSION}/otp:${String(context.length)}:`;
    return bytesToHex(hmac(sha3_512, key, utf8ToBytes(label + contextId + otp)));
  } finally {
    zeroize(key);
  }
}

/**
 * Checks a one-time password against the value of `hashOtp`.
 *
 * It keeps no state. Your code must delete a used code, expire old ones and limit the
 * number of tries.
 */
export function verifyOtp(
  otp: string,
  otpHash: string,
  contextId: string,
  pepper: string,
): boolean {
  return constantTimeEqual(hexToBytes(hashOtp(otp, contextId, pepper)), hexToBytes(otpHash));
}
