/** ==============================================================
 * 🚨 Errors
 * ---------------------------------------------------------------
 * The one error class of this package, with a typed code.
 * Messages never hold keys, plaintext or other input bytes.
 *
 * HOW TO RUN:
 *   import { KavachaPqcError } from "@itsaorg/kavacha-pqc";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import type { KavachaPqcErrorCode } from "./types/index.js";

/**
 * Every failure of this package. Branch on `code`, not on `message`.
 *
 * The original error of a crypto library is deliberately not attached as `cause`,
 * because its message can describe internal state.
 *
 * @example
 * ```ts
 * try {
 *   verifyToken(publicKeyB64, token, { issuer: "auth", audience: "billing" });
 * } catch (error) {
 *   if (error instanceof KavachaPqcError && error.code === "TOKEN_EXPIRED") {
 *     // ask for a new token
 *   }
 * }
 * ```
 */
export class KavachaPqcError extends Error {
  readonly code: KavachaPqcErrorCode;

  constructor(code: KavachaPqcErrorCode, message: string) {
    super(message);
    this.name = "KavachaPqcError";
    this.code = code;
  }
}
