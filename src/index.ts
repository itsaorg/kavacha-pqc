/** ==============================================================
 * 🛡️ @itsaorg/kavacha-pqc
 * ---------------------------------------------------------------
 * Public entry: every module of the package.
 *
 * HOW TO RUN:
 *   import { seal, unseal } from "@itsaorg/kavacha-pqc";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

/**
 * Post-quantum cryptography for Cloudflare Workers, Node.js and browsers.
 *
 * | You want to | Use | Algorithm |
 * | --- | --- | --- |
 * | Encrypt to somebody's public key | `seal`, `unseal` | ML-KEM with AES-256-GCM |
 * | Encrypt with a key both sides have | `encryptSymmetric` | AES-256-GCM |
 * | Agree on a session key | `encapsulateSecret`, `deriveKey` | ML-KEM, HKDF-SHA3-512 |
 * | Sign messages | `signBytes`, `verifyBytes` | ML-DSA |
 * | Issue auth tokens | `signToken`, `verifyToken` | ML-DSA |
 * | Sign records for many years | `signArchive`, `verifyArchive` | SLH-DSA |
 * | Store passwords | `hashPassword`, `verifyPassword` | Argon2id |
 * | Fingerprint data, chain logs | `hashQuantumSafe`, `hmacSha3_512` | SHA3-512 |
 *
 * @packageDocumentation
 */
export * from "./errors.js";
export type { KavachaPqcErrorCode } from "./types/index.js";
export * from "./encoding.js";
export * from "./sym.js";
export * from "./kem.js";
export * from "./dsa.js";
export * from "./token.js";
export * from "./slh.js";
export * from "./hash.js";
