/** ==============================================================
 * 🧾 Public types
 * ---------------------------------------------------------------
 * Every type that the public functions take or return.
 *
 * HOW TO RUN:
 *   import type { KemVariant } from "@itsaorg/kavacha-pqc";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

/** Machine-readable reason of a `KavachaPqcError`. */
export type KavachaPqcErrorCode =
  | "INVALID_ENVELOPE"
  | "UNSUPPORTED_ALGORITHM"
  | "SIGNATURE_INVALID"
  | "DECRYPTION_FAILED"
  | "TOKEN_EXPIRED"
  | "TOKEN_CLAIMS_INVALID"
  | "INVALID_KEY_LENGTH"
  | "INVALID_ARGUMENT";

/** ML-KEM parameter set (FIPS 203). 768 is NIST category 3, 1024 is category 5. */
export type KemVariant = "ML-KEM-768" | "ML-KEM-1024";

/** ML-DSA parameter set (FIPS 204). 65 is NIST category 3, 87 is category 5. */
export type DsaVariant = "ML-DSA-65" | "ML-DSA-87";

/** SLH-DSA parameter set (FIPS 205). 128f is NIST category 1, 256f is category 5. */
export type SlhVariant = "SLH-DSA-SHAKE-128f" | "SLH-DSA-SHAKE-256f";

/** Text form of a digest or a MAC. */
export type DigestEncoding = "hex" | "base64url";

/** ML-KEM key pair. Both keys are unpadded base64url. */
export interface KemKeyPair {
  readonly variant: KemVariant;
  readonly publicKeyB64: string;
  readonly secretKeyB64: string;
}

/** ML-DSA key pair. Both keys are unpadded base64url. */
export interface DsaKeyPair {
  readonly variant: DsaVariant;
  readonly publicKeyB64: string;
  readonly secretKeyB64: string;
}

/** SLH-DSA key pair. Both keys are unpadded base64url. */
export interface SlhKeyPair {
  readonly variant: SlhVariant;
  readonly publicKeyB64: string;
  readonly secretKeyB64: string;
}

/** Options of `seal`. */
export interface SealOptions {
  /** Refuse the key unless it belongs to this variant. Default: the variant of the key. */
  readonly variant?: KemVariant | undefined;
  /** Context that must be the same in `unseal`. It is authenticated, not encrypted. */
  readonly aad?: string | Uint8Array | undefined;
}

/** Result of `encapsulateSecret`. */
export interface EncapsulatedSecret {
  readonly variant: KemVariant;
  /** 32 secret bytes. Pass them to `deriveKey`, then wipe them with `zeroize`. */
  readonly sharedSecret: Uint8Array;
  /** Send this to the owner of the public key. */
  readonly kemCipherTextB64: string;
}

/** Options of `signToken`. */
export interface SignTokenOptions {
  readonly issuer: string;
  readonly audience: string;
  readonly subject: string;
  /** Lifetime in whole seconds, 1 or more. */
  readonly expiresInSeconds: number;
  /** Refuse the key unless it belongs to this variant. Default: the variant of the key. */
  readonly variant?: DsaVariant | undefined;
}

/** What `verifyToken` requires of a token. */
export interface VerifyTokenOptions {
  readonly issuer: string;
  readonly audience: string;
  /** Extra seconds after `exp` for clocks that differ. Default 0, at most 300. */
  readonly clockToleranceSeconds?: number | undefined;
}

/** Claims that `signToken` sets and `verifyToken` returns next to your own. */
export interface TokenClaims {
  readonly iss: string;
  readonly aud: string;
  readonly sub: string;
  readonly iat: number;
  readonly exp: number;
  readonly jti: string;
}

/** Argon2id cost: memory in KiB, passes and lanes. */
export interface PasswordHashParams {
  readonly m?: number | undefined;
  readonly t?: number | undefined;
  readonly p?: number | undefined;
}
