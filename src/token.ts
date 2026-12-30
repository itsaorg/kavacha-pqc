/** ==============================================================
 * 🎫 Signed tokens
 * ---------------------------------------------------------------
 * Short-lived auth tokens signed with ML-DSA. Like a JWT, but with
 * one format, no algorithm choice for the sender and required claims.
 *
 * HOW TO RUN:
 *   import { signToken, verifyToken } from "@itsaorg/kavacha-pqc/token";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { bytesToBase64Url, bytesToUtf8, utf8ToBytes } from "./encoding.js";
import { KavachaPqcError } from "./errors.js";
import { decodePart, openEnvelope, VERSION } from "./internal/envelope.js";
import { DSA_IDS, mlDsaSign, mlDsaVerify } from "./internal/ml-dsa.js";
import type { SignTokenOptions, TokenClaims, VerifyTokenOptions } from "./types/index.js";

export type { SignTokenOptions, TokenClaims, VerifyTokenOptions } from "./types/index.js";

const TYPE = "KVT";
/** FIPS 204 context. A signature of `signBytes` can never pass as a token, or the reverse. */
const CONTEXT = utf8ToBytes(`kavacha-pqc/${VERSION}/token`);
const RESERVED = ["iss", "aud", "sub", "iat", "exp", "nbf", "jti"];
const MAX_TOLERANCE_SECONDS = 300;

const claimsError = (message: string) => new KavachaPqcError("TOKEN_CLAIMS_INVALID", message);

function requireText(value: unknown, name: string): string {
  if (typeof value !== "string" || value === "") {
    throw new KavachaPqcError("INVALID_ARGUMENT", `${name} must be text that is not empty`);
  }
  return value;
}

function encodeJson(value: object): string {
  return bytesToBase64Url(utf8ToBytes(JSON.stringify(value)));
}

function decodeJson(part: string | undefined): Record<string, unknown> {
  const bytes = decodePart(part);
  let value: unknown;
  try {
    value = JSON.parse(bytesToUtf8(bytes));
  } catch {
    value = undefined;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "A part of the token is not a JSON object");
  }
  return value as Record<string, unknown>;
}

/**
 * Signs claims as a token, for example for calls between your services.
 *
 * It sets `iss`, `aud`, `sub`, `iat`, `exp` and `jti` itself and throws
 * `TOKEN_CLAIMS_INVALID` when your claims hold one of them or `nbf`. Everybody who has the
 * token can read the claims, so put no secrets in it.
 *
 * A token has at least 4.6 KB with ML-DSA-65 and 6.4 KB with ML-DSA-87. It fits in an
 * `Authorization` header, but not in a cookie, which browsers limit to 4 KB.
 *
 * @returns `kv1.mldsa65.<header>.<claims>.<signature>`, or `kv1.mldsa87...`
 */
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters -- callers name their claims type
export function signToken<T extends object>(
  secretKeyB64: string,
  claims: T,
  options: SignTokenOptions,
): string {
  if (typeof claims !== "object" || (claims as unknown) === null || Array.isArray(claims)) {
    throw claimsError("The claims must be an object");
  }
  if (RESERVED.some((name) => Object.hasOwn(claims, name))) {
    throw claimsError(`The claims must not hold ${RESERVED.join(", ")}`);
  }
  if (!Number.isSafeInteger(options.expiresInSeconds) || options.expiresInSeconds < 1) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "expiresInSeconds must be 1 or more");
  }
  const iat = Math.floor(Date.now() / 1000);
  const registered: TokenClaims = {
    iss: requireText(options.issuer, "issuer"),
    aud: requireText(options.audience, "audience"),
    sub: requireText(options.subject, "subject"),
    iat,
    exp: iat + options.expiresInSeconds,
    jti: globalThis.crypto.randomUUID(),
  };
  const payload = encodeJson({ ...claims, ...registered });
  let signingInput = "";
  const { signatureB64 } = mlDsaSign(
    secretKeyB64,
    (alg) => {
      const header = encodeJson({ alg, typ: TYPE, v: 1 });
      signingInput = `${VERSION}.${DSA_IDS[alg]}.${header}.${payload}`;
      return utf8ToBytes(signingInput);
    },
    options.variant,
    CONTEXT,
  );
  return `${signingInput}.${signatureB64}`;
}

/**
 * Checks a token and returns its claims.
 *
 * It checks the prefix, the header, the signature, then `exp`, `iss` and `aud`, and reads
 * the claims only after the signature. It always throws on a bad token, so there is no
 * result to forget to check.
 *
 * `T` describes the claims that you signed. It is not checked at run time.
 */
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters -- callers name their claims type
export function verifyToken<T extends object = Record<string, unknown>>(
  publicKeyB64: string,
  token: string,
  expected: VerifyTokenOptions,
): T & TokenClaims {
  const issuer = requireText(expected.issuer, "issuer");
  const audience = requireText(expected.audience, "audience");
  const tolerance = expected.clockToleranceSeconds ?? 0;
  if (!(tolerance >= 0 && tolerance <= MAX_TOLERANCE_SECONDS)) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "clockToleranceSeconds must be 0 to 300");
  }

  const { variant, parts } = openEnvelope(token, DSA_IDS, 3);
  const header = decodeJson(parts[0]);
  if (header["typ"] !== TYPE || header["v"] !== 1) {
    throw new KavachaPqcError("INVALID_ENVELOPE", "The token has another type or version");
  }
  if (header["alg"] !== variant) {
    throw new KavachaPqcError("UNSUPPORTED_ALGORITHM", "The token header names another algorithm");
  }

  const signingInput = utf8ToBytes(token.slice(0, token.lastIndexOf(".")));
  if (!mlDsaVerify(publicKeyB64, signingInput, decodePart(parts[2]), variant, CONTEXT)) {
    throw new KavachaPqcError("SIGNATURE_INVALID", "The token signature is not valid");
  }

  const claims = decodeJson(parts[1]);
  const { exp, iat, sub, jti } = claims;
  if (!Number.isSafeInteger(exp) || !Number.isSafeInteger(iat)) {
    throw claimsError("The token has no valid exp or iat");
  }
  if (typeof sub !== "string" || typeof jti !== "string") {
    throw claimsError("The token has no valid sub or jti");
  }
  if (Date.now() / 1000 >= (exp as number) + tolerance) {
    throw new KavachaPqcError("TOKEN_EXPIRED", "The token has expired");
  }
  if (claims["iss"] !== issuer) {
    throw claimsError("The token has another issuer");
  }
  if (claims["aud"] !== audience) {
    throw claimsError("The token is for another audience");
  }
  return claims as T & TokenClaims;
}
