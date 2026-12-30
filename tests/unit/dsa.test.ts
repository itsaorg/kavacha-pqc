/** ==============================================================
 * 🧪 ML-DSA tests
 * ---------------------------------------------------------------
 * Round trips, tampering, variants and interop with OpenSSL.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  generateDsaKeyPair,
  randomBytes,
  signBytes,
  verifyBytes,
} from "../../src/index.js";
import type { DsaVariant } from "../../src/index.js";
import { expectCode, replacePart, tamper } from "../helpers.js";

const cases = [
  { variant: "ML-DSA-65", id: "mldsa65", node: "ml-dsa-65" },
  { variant: "ML-DSA-87", id: "mldsa87", node: "ml-dsa-87" },
] as const;
const pairs = {
  "ML-DSA-65": generateDsaKeyPair(),
  "ML-DSA-87": generateDsaKeyPair("ML-DSA-87"),
};

describe.each(cases)("$variant", ({ variant, id, node }) => {
  const { publicKeyB64, secretKeyB64 } = pairs[variant];

  it("signs and verifies text and bytes, with hedged signatures", () => {
    const signature = signBytes(secretKeyB64, "hello", variant);
    expect(signature.startsWith(`kv1.${id}.`)).toBe(true);
    expect(verifyBytes(publicKeyB64, "hello", signature, variant)).toBe(true);
    expect(signBytes(secretKeyB64, "hello")).not.toBe(signature);
    const bytes = randomBytes(5000);
    expect(verifyBytes(publicKeyB64, bytes, signBytes(secretKeyB64, bytes))).toBe(true);
  });

  it("rejects another message, signature or key", () => {
    const signature = signBytes(secretKeyB64, "hello");
    expect(verifyBytes(publicKeyB64, "hellp", signature)).toBe(false);
    for (const bit of [0, 9000, 20_000]) {
      expect(verifyBytes(publicKeyB64, "hello", tamper(signature, 2, bit))).toBe(false);
    }
    const other = generateDsaKeyPair(variant).publicKeyB64;
    expect(verifyBytes(other, "hello", signature)).toBe(false);
  });

  it("works with OpenSSL in both directions", () => {
    const message = Buffer.from("interop");
    const key = createPublicKey({
      key: Buffer.from(base64UrlToBytes(publicKeyB64)),
      format: "raw-public",
      asymmetricKeyType: node,
    } as never);
    const ours = base64UrlToBytes(signBytes(secretKeyB64, message).split(".")[2] ?? "");
    expect(verify(null, message, key, ours)).toBe(true);

    const pair = generateKeyPairSync(node as "ml-dsa-65");
    const raw = pair.publicKey.export({ format: "raw-public" } as never) as unknown as Uint8Array;
    const theirs = `kv1.${id}.${bytesToBase64Url(sign(null, message, pair.privateKey))}`;
    expect(verifyBytes(bytesToBase64Url(raw), message, theirs)).toBe(true);
  });
});

describe("misuse", () => {
  const small = pairs["ML-DSA-65"];
  const large = pairs["ML-DSA-87"];

  it("rejects unknown headers and other variants", async () => {
    const signature = signBytes(small.secretKeyB64, "x");
    const run =
      (text: string, key = small.publicKeyB64, variant?: DsaVariant) =>
      () =>
        verifyBytes(key, "x", text, variant);
    await expectCode(run(replacePart(signature, 1, "es256")), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(replacePart(signature, 1, "mldsa44")), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(replacePart(signature, 1, "mldsa87")), "INVALID_ENVELOPE");
    await expectCode(run(replacePart(signature, 0, "kv2")), "INVALID_ENVELOPE");
    await expectCode(run(signature, small.publicKeyB64, "ML-DSA-87"), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(signature, large.publicKeyB64), "INVALID_KEY_LENGTH");
  });

  it("rejects wrong and malformed keys", async () => {
    await expectCode(() => signBytes(small.publicKeyB64, "x"), "INVALID_KEY_LENGTH");
    await expectCode(() => signBytes(small.secretKeyB64, "x", "ML-DSA-87"), "INVALID_KEY_LENGTH");
    const garbage = bytesToBase64Url(new Uint8Array(4032).fill(255));
    await expectCode(() => signBytes(garbage, "x"), "INVALID_ARGUMENT");
  });
});
