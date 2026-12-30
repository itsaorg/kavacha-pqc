/** ==============================================================
 * 🧪 Token tests
 * ---------------------------------------------------------------
 * Life cycle, claims, algorithm downgrades and forged tokens.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  bytesToBase64Url,
  generateDsaKeyPair,
  signBytes,
  signToken,
  utf8ToBytes,
  verifyToken,
} from "../../src/index.js";
import type { SignTokenOptions } from "../../src/index.js";
import { DSA_IDS, mlDsaSign } from "../../src/internal/ml-dsa.js";
import { expectCode, failure, replacePart, tamper } from "../helpers.js";

const { publicKeyB64, secretKeyB64 } = generateDsaKeyPair();
const options = { issuer: "auth", audience: "billing", subject: "user-42", expiresInSeconds: 60 };
const expected = { issuer: "auth", audience: "billing" };
const START = new Date("2026-12-30T12:00:00.900Z");

const encode = (value: unknown) => bytesToBase64Url(utf8ToBytes(JSON.stringify(value)));

/** A token with any header and claims, correctly signed with the real key. */
function forge(header: unknown, claims: unknown, id = "mldsa65"): string {
  const input = `kv1.${id}.${encode(header)}.${encode(claims)}`;
  const context = utf8ToBytes("kavacha-pqc/kv1/token");
  const signed = mlDsaSign(secretKeyB64, () => utf8ToBytes(input), undefined, context);
  return `${input}.${signed.signatureB64}`;
}

const goodHeader = { alg: "ML-DSA-65", typ: "KVT", v: 1 };
const now = Math.floor(START.getTime() / 1000);
const goodClaims = { iss: "auth", aud: "billing", sub: "u", iat: now, exp: now + 60, jti: "1" };

beforeEach(() => {
  vi.useFakeTimers({ now: START, toFake: ["Date"] });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("life cycle", () => {
  it("returns the claims of a valid token", () => {
    const token = signToken(secretKeyB64, { role: "admin" }, options);
    expect(token.split(".")).toHaveLength(5);
    const claims = verifyToken<{ role: string }>(publicKeyB64, token, expected);
    expect(claims).toMatchObject({ role: "admin", iss: "auth", aud: "billing", sub: "user-42" });
    expect(claims.iat).toBe(now);
    expect(claims.exp).toBe(now + 60);
    expect(claims.jti).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("works with ML-DSA-87", async () => {
    const pair = generateDsaKeyPair("ML-DSA-87");
    const token = signToken(pair.secretKeyB64, {}, { ...options, variant: "ML-DSA-87" });
    expect(token.startsWith("kv1.mldsa87.")).toBe(true);
    expect(verifyToken(pair.publicKeyB64, token, expected).sub).toBe("user-42");
    await expectCode(() => verifyToken(publicKeyB64, token, expected), "INVALID_KEY_LENGTH");
  });

  it("expires at exp, and later with a tolerance", async () => {
    const token = signToken(secretKeyB64, {}, options);
    const at = (seconds: number, clockToleranceSeconds?: number) => () => {
      vi.setSystemTime((now + seconds) * 1000);
      return verifyToken(publicKeyB64, token, { ...expected, clockToleranceSeconds });
    };
    expect(at(59)().sub).toBe("user-42");
    await expectCode(at(60), "TOKEN_EXPIRED");
    expect(at(69, 10)().sub).toBe("user-42");
    await expectCode(at(70, 10), "TOKEN_EXPIRED");
    await expectCode(at(0, Number.NaN), "INVALID_ARGUMENT");
    await expectCode(at(0, Number.POSITIVE_INFINITY), "INVALID_ARGUMENT");
    await expectCode(at(0, -1), "INVALID_ARGUMENT");
  });

  it("rejects another issuer or audience", async () => {
    const token = signToken(secretKeyB64, {}, options);
    const run = (change: object) => () =>
      verifyToken(publicKeyB64, token, { ...expected, ...change });
    await expectCode(run({ issuer: "evil" }), "TOKEN_CLAIMS_INVALID");
    await expectCode(run({ audience: "shipping" }), "TOKEN_CLAIMS_INVALID");
    await expectCode(run({ audience: undefined }), "INVALID_ARGUMENT");
    await expectCode(run({ issuer: "" }), "INVALID_ARGUMENT");
  });
});

describe("forged tokens", () => {
  it.each(["RS256", "ES256", "EdDSA", "HS256", "none", "ML-DSA-44", "ML-DSA-87", undefined])(
    "rejects alg %s in the header",
    async (alg) => {
      const token = forge({ ...goodHeader, alg }, goodClaims);
      await expectCode(() => verifyToken(publicKeyB64, token, expected), "UNSUPPORTED_ALGORITHM");
    },
  );

  it.each(["rs256", "none", "mldsa44", ""])("rejects %j in the prefix", async (id) => {
    const token = forge(goodHeader, goodClaims, id);
    await expectCode(() => verifyToken(publicKeyB64, token, expected), "UNSUPPORTED_ALGORITHM");
  });

  it("rejects a JWT and an empty signature", async () => {
    const jwt = `${encode({ alg: "none", typ: "JWT" })}.${encode(goodClaims)}.`;
    await expectCode(() => verifyToken(publicKeyB64, jwt, expected), "INVALID_ENVELOPE");
    const unsigned = replacePart(signToken(secretKeyB64, {}, options), 4, "");
    await expectCode(() => verifyToken(publicKeyB64, unsigned, expected), "INVALID_ENVELOPE");
  });

  it("rejects another type or version", async () => {
    for (const change of [{ typ: "JWT" }, { typ: undefined }, { v: 2 }, { v: "1" }]) {
      const token = forge({ ...goodHeader, ...change }, goodClaims);
      await expectCode(() => verifyToken(publicKeyB64, token, expected), "INVALID_ENVELOPE");
    }
  });

  it("rejects changed claims, changed signatures and other keys", async () => {
    const token = signToken(secretKeyB64, { role: "user" }, options);
    const run =
      (text: string, key = publicKeyB64) =>
      () =>
        verifyToken(key, text, expected);
    const admin = replacePart(token, 3, encode({ ...goodClaims, role: "admin" }));
    await expectCode(run(admin), "SIGNATURE_INVALID");
    await expectCode(run(tamper(token, 3)), "SIGNATURE_INVALID");
    await expectCode(run(tamper(token, 4)), "SIGNATURE_INVALID");
    await expectCode(run(token, generateDsaKeyPair().publicKeyB64), "SIGNATURE_INVALID");
  });

  it("rejects a signature of signBytes over the same text", async () => {
    const input = `kv1.${DSA_IDS["ML-DSA-65"]}.${encode(goodHeader)}.${encode(goodClaims)}`;
    const token = `${input}.${signBytes(secretKeyB64, input).split(".")[2] ?? ""}`;
    await expectCode(() => verifyToken(publicKeyB64, token, expected), "SIGNATURE_INVALID");
  });

  it("rejects signed claims that are incomplete", async () => {
    for (const change of [
      { exp: undefined },
      { exp: "9" },
      { iat: null },
      { sub: 1 },
      { jti: 1 },
    ]) {
      const token = forge(goodHeader, { ...goodClaims, ...change });
      await expectCode(() => verifyToken(publicKeyB64, token, expected), "TOKEN_CLAIMS_INVALID");
    }
    await expectCode(
      () => verifyToken(publicKeyB64, forge(goodHeader, [1]), expected),
      "INVALID_ENVELOPE",
    );
  });
});

describe("signing misuse", () => {
  const run =
    (claims: object, change: Partial<SignTokenOptions> = {}) =>
    () =>
      signToken(secretKeyB64, claims, { ...options, ...change });

  it.each(["iss", "aud", "sub", "iat", "exp", "nbf", "jti"])(
    "refuses the claim %s",
    async (name) => {
      await expectCode(run({ [name]: 1 }), "TOKEN_CLAIMS_INVALID");
    },
  );

  it("refuses other bad input", async () => {
    await expectCode(run([]), "TOKEN_CLAIMS_INVALID");
    await expectCode(run(null as unknown as object), "TOKEN_CLAIMS_INVALID");
    for (const expiresInSeconds of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expectCode(run({}, { expiresInSeconds }), "INVALID_ARGUMENT");
    }
    await expectCode(run({}, { subject: "" }), "INVALID_ARGUMENT");
    await expectCode(run({}, { variant: "ML-DSA-87" }), "INVALID_KEY_LENGTH");
  });

  it("does not put the secret key in an error", async () => {
    const error = await failure(() => signToken(secretKeyB64.slice(4), {}, options));
    expect(error.name).toBe("KavachaPqcError");
    expect(error.message).not.toContain(secretKeyB64.slice(4, 20));
    expect(error.cause).toBeUndefined();
  });
});
