/** ==============================================================
 * 🧪 ML-KEM tests
 * ---------------------------------------------------------------
 * Round trips, one-bit tampering, AAD, downgrades, wiping and a check
 * of the wire format against OpenSSL.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import {
  createDecipheriv,
  createPublicKey,
  decapsulate,
  encapsulate,
  generateKeyPairSync,
  hkdfSync,
} from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  decapsulateSecret,
  encapsulateSecret,
  generateKemKeyPair,
  randomBytes,
  seal,
  unseal,
  unsealUtf8,
} from "../../src/index.js";
import type { KemVariant } from "../../src/index.js";
import { expectCode, flipBit, replacePart, tamper } from "../helpers.js";

const cases = [
  { variant: "ML-KEM-768", id: "mlkem768-aes256gcm", node: "ml-kem-768" },
  { variant: "ML-KEM-1024", id: "mlkem1024-aes256gcm", node: "ml-kem-1024" },
] as const;
const pairs = {
  "ML-KEM-768": generateKemKeyPair(),
  "ML-KEM-1024": generateKemKeyPair("ML-KEM-1024"),
};

describe.each(cases)("$variant", ({ variant, id, node }) => {
  const { publicKeyB64, secretKeyB64 } = pairs[variant];

  it("round-trips text, bytes and empty data", async () => {
    const envelope = await seal(publicKeyB64, "ABCDE1234F 🛡️", { variant, aad: "users:42:pan" });
    expect(envelope.startsWith(`kv1.${id}.`)).toBe(true);
    expect(envelope.split(".")).toHaveLength(5);
    expect(await unsealUtf8(secretKeyB64, envelope, "users:42:pan")).toBe("ABCDE1234F 🛡️");
    const bytes = randomBytes(100_000);
    const opened = await unseal(secretKeyB64, await seal(publicKeyB64, bytes));
    expect(Buffer.from(opened).equals(bytes)).toBe(true);
    expect(await unsealUtf8(secretKeyB64, await seal(publicKeyB64, ""))).toBe("");
  });

  it("never gives the same envelope twice", async () => {
    const [a, b] = await Promise.all([seal(publicKeyB64, "x"), seal(publicKeyB64, "x")]);
    for (const part of [2, 3, 4]) {
      expect(a.split(".")[part]).not.toBe(b.split(".")[part]);
    }
  });

  it("fails when one bit of the KEM ciphertext, IV, ciphertext or tag changes", async () => {
    const envelope = await seal(publicKeyB64, "secret", { aad: "a" });
    const lastBit = (part: number) =>
      base64UrlToBytes(envelope.split(".")[part] ?? "").length * 8 - 1;
    for (const part of [2, 3, 4]) {
      for (const bit of [0, lastBit(part)]) {
        await expectCode(
          () => unseal(secretKeyB64, tamper(envelope, part, bit), "a"),
          "DECRYPTION_FAILED",
        );
      }
    }
  });

  it("fails with another AAD or another key", async () => {
    const envelope = await seal(publicKeyB64, "secret", { aad: Uint8Array.of(0b1000) });
    const other = generateKemKeyPair(variant).secretKeyB64;
    const run = (key: string, aad?: Uint8Array) => () => unseal(key, envelope, aad);
    await expectCode(run(secretKeyB64, Uint8Array.of(0b1001)), "DECRYPTION_FAILED");
    await expectCode(run(secretKeyB64), "DECRYPTION_FAILED");
    await expectCode(run(other, Uint8Array.of(0b1000)), "DECRYPTION_FAILED");
  });

  it("seals what OpenSSL can open, following the documented format", async () => {
    const { publicKey, privateKey } = generateKeyPairSync(node as "ml-kem-768");
    const raw = publicKey.export({ format: "raw-public" } as never) as unknown as Uint8Array;
    const envelope = await seal(bytesToBase64Url(raw), "interop", { aad: "ctx" });
    const [kem, iv, data] = envelope.split(".").slice(2).map(base64UrlToBytes);
    if (!kem || !iv || !data) throw new Error("incomplete envelope");
    const secret = decapsulate(privateKey, kem);
    const key = hkdfSync("sha3-512", secret, "", `kavacha-pqc/kv1/seal/${id}`, 32);
    const decipher = createDecipheriv("aes-256-gcm", new Uint8Array(key), iv);
    decipher.setAAD(Buffer.from("ctx"));
    decipher.setAuthTag(data.subarray(-16));
    const text = Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()]);
    expect(text.toString()).toBe("interop");
  });

  it("decapsulates what OpenSSL encapsulated", () => {
    const key = createPublicKey({
      key: Buffer.from(base64UrlToBytes(publicKeyB64)),
      format: "raw-public",
      asymmetricKeyType: node,
    } as never);
    const { sharedKey, ciphertext } = encapsulate(key);
    const secret = decapsulateSecret(secretKeyB64, bytesToBase64Url(ciphertext));
    expect(bytesToHex(secret)).toBe(bytesToHex(sharedKey));
  });

  it("agrees on a secret, and gives another one for a changed ciphertext", () => {
    const { sharedSecret, kemCipherTextB64, variant: used } = encapsulateSecret(publicKeyB64);
    expect(used).toBe(variant);
    expect(sharedSecret.length).toBe(32);
    const same = decapsulateSecret(secretKeyB64, kemCipherTextB64);
    expect(bytesToHex(same)).toBe(bytesToHex(sharedSecret));
    const other = decapsulateSecret(secretKeyB64, flipBit(kemCipherTextB64));
    expect(bytesToHex(other)).not.toBe(bytesToHex(sharedSecret));
  });
});

describe("misuse", () => {
  const small = pairs["ML-KEM-768"];
  const large = pairs["ML-KEM-1024"];

  it("rejects relabelled, unknown and older headers", async () => {
    const envelope = await seal(large.publicKeyB64, "x");
    const run =
      (text: string, key = large.secretKeyB64) =>
      () =>
        unseal(key, text);
    const relabelled = replacePart(envelope, 1, "mlkem768-aes256gcm");
    await expectCode(run(relabelled), "INVALID_KEY_LENGTH");
    await expectCode(run(relabelled, small.secretKeyB64), "INVALID_ENVELOPE");
    await expectCode(run(envelope, small.secretKeyB64), "INVALID_KEY_LENGTH");
    await expectCode(run(replacePart(envelope, 1, "mlkem512-aes256gcm")), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(replacePart(envelope, 1, "rsa-oaep")), "UNSUPPORTED_ALGORITHM");
    await expectCode(run(replacePart(envelope, 0, "kv0")), "INVALID_ENVELOPE");
  });

  it("rejects wrong keys and variants", async () => {
    const run = (key: string, variant?: KemVariant) => () => seal(key, "x", { variant });
    await expectCode(run(small.publicKeyB64, "ML-KEM-1024"), "INVALID_KEY_LENGTH");
    await expectCode(run(small.secretKeyB64), "INVALID_KEY_LENGTH");
    await expectCode(run(small.publicKeyB64, "ML-KEM-512" as KemVariant), "UNSUPPORTED_ALGORITHM");
    await expectCode(run("not base64url!"), "INVALID_ARGUMENT");
    await expectCode(run(bytesToBase64Url(new Uint8Array(1184).fill(255))), "INVALID_ARGUMENT");
    await expectCode(() => generateKemKeyPair("toString" as KemVariant), "UNSUPPORTED_ALGORITHM");
    await expectCode(() => decapsulateSecret(small.secretKeyB64, "AAAA"), "INVALID_ENVELOPE");
  });
});

describe("wiping", () => {
  afterEach(() => vi.restoreAllMocks());

  /** Keeps every 32-byte buffer that is imported as an AES key, without copying it. */
  function captureKeys(): { keys: Uint8Array[]; wasSecret: boolean[] } {
    const captured = { keys: [] as Uint8Array[], wasSecret: [] as boolean[] };
    const subtle = globalThis.crypto.subtle;
    const original = subtle.importKey.bind(subtle) as (...args: unknown[]) => Promise<CryptoKey>;
    vi.spyOn(subtle, "importKey").mockImplementation(((...args: unknown[]) => {
      const key = args[1] as Uint8Array;
      captured.keys.push(key);
      captured.wasSecret.push(key.some((byte) => byte !== 0));
      return original(...args);
    }) as never);
    return captured;
  }

  it("wipes the AES key after success and after a failure", async () => {
    const { publicKeyB64, secretKeyB64 } = pairs["ML-KEM-768"];
    const captured = captureKeys();
    const envelope = await seal(publicKeyB64, "x");
    await unseal(secretKeyB64, envelope);
    await expectCode(() => unseal(secretKeyB64, envelope, "wrong"), "DECRYPTION_FAILED");
    expect(captured.wasSecret).toEqual([true, true, true]);
    for (const key of captured.keys) {
      expect(key.every((byte) => byte === 0)).toBe(true);
    }
  });
});
