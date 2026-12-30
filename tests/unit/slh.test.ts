/** ==============================================================
 * 🧪 SLH-DSA tests
 * ---------------------------------------------------------------
 * Round trips, tampering, a mixed-up key and interop with OpenSSL.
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
  generateSlhKeyPair,
  signArchive,
  verifyArchive,
} from "../../src/index.js";
import type { SlhVariant } from "../../src/index.js";
import { expectCode, replacePart, tamper } from "../helpers.js";

const cases = [
  { variant: "SLH-DSA-SHAKE-128f", id: "slhdsa-shake128f", node: "slh-dsa-shake-128f" },
  { variant: "SLH-DSA-SHAKE-256f", id: "slhdsa-shake256f", node: "slh-dsa-shake-256f" },
] as const;
const pairs = {
  "SLH-DSA-SHAKE-128f": generateSlhKeyPair(),
  "SLH-DSA-SHAKE-256f": generateSlhKeyPair("SLH-DSA-SHAKE-256f"),
};
const invoice = JSON.stringify({ invoice: "GST-2026-001", total: "11800.00" });

describe.each(cases)("$variant", { timeout: 30_000 }, ({ variant, id, node }) => {
  const { publicKeyB64, secretKeyB64 } = pairs[variant];
  const signature = signArchive(secretKeyB64, invoice, variant);

  it("verifies its own signature and rejects changes", () => {
    expect(signature.startsWith(`kv1.${id}.`)).toBe(true);
    expect(verifyArchive(publicKeyB64, invoice, signature)).toBe(true);
    expect(verifyArchive(publicKeyB64, new TextEncoder().encode(invoice), signature)).toBe(true);
    expect(verifyArchive(publicKeyB64, `${invoice} `, signature)).toBe(false);
    for (const bit of [0, 70_000, 136_703]) {
      expect(verifyArchive(publicKeyB64, invoice, tamper(signature, 2, bit))).toBe(false);
    }
    const other = generateSlhKeyPair(variant).publicKeyB64;
    expect(verifyArchive(other, invoice, signature)).toBe(false);
  });

  it("works with OpenSSL in both directions", () => {
    const message = Buffer.from(invoice);
    const key = createPublicKey({
      key: Buffer.from(base64UrlToBytes(publicKeyB64)),
      format: "raw-public",
      asymmetricKeyType: node,
    } as never);
    const ours = base64UrlToBytes(signature.split(".")[2] ?? "");
    expect(verify(null, message, key, ours)).toBe(true);

    const pair = generateKeyPairSync(node as "slh-dsa-shake-128f");
    const raw = pair.publicKey.export({ format: "raw-public" } as never) as unknown as Uint8Array;
    const theirs = `kv1.${id}.${bytesToBase64Url(sign(null, message, pair.privateKey))}`;
    expect(verifyArchive(bytesToBase64Url(raw), message, theirs)).toBe(true);
  });
});

describe("misuse", { timeout: 30_000 }, () => {
  const small = pairs["SLH-DSA-SHAKE-128f"];
  const large = pairs["SLH-DSA-SHAKE-256f"];

  it("refuses a 256f public key that is passed as a 128f secret key", async () => {
    await expectCode(() => signArchive(large.publicKeyB64, "x"), "INVALID_ARGUMENT");
  });

  it("rejects other headers, variants and lengths", async () => {
    const signature = signArchive(small.secretKeyB64, "x");
    const run =
      (text: string, key = small.publicKeyB64) =>
      () =>
        verifyArchive(key, "x", text);
    await expectCode(run(replacePart(signature, 1, "slhdsa-sha2128f")), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(replacePart(signature, 1, "slhdsa-shake256f")), "INVALID_ENVELOPE");
    await expectCode(run(replacePart(signature, 0, "kv0")), "INVALID_ENVELOPE");
    await expectCode(run(signature, large.publicKeyB64), "INVALID_KEY_LENGTH");
    await expectCode(
      () => signArchive(small.secretKeyB64, "x", "SLH-DSA-SHAKE-256f"),
      "INVALID_KEY_LENGTH",
    );
    await expectCode(
      () => generateSlhKeyPair("SLH-DSA-SHAKE-128s" as SlhVariant),
      "UNSUPPORTED_ALGORITHM",
    );
  });
});
