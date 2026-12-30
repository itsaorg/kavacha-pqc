/** ==============================================================
 * 🧪 Public API test
 * ---------------------------------------------------------------
 * The entry points of the package, and its rules: approved
 * dependencies only, and nothing that needs Node.js.
 *
 * HOW TO RUN:
 *   npm run vitest:run
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as api from "../../src/index.js";

const root = new URL("../../", import.meta.url);
const pkg = JSON.parse(readFileSync(new URL("package.json", root), "utf8")) as {
  exports: Record<string, { types: string; default: string }>;
  dependencies: Record<string, string>;
};
const modules = ["encoding", "kem", "dsa", "slh", "sym", "hash", "token"];

describe("public API", () => {
  it("exports the documented functions from the root", () => {
    expect(Object.keys(api).sort()).toMatchInlineSnapshot(`
      [
        "KavachaPqcError",
        "base64UrlToBytes",
        "bytesToBase64Url",
        "bytesToHex",
        "bytesToUtf8",
        "constantTimeEqual",
        "decapsulateSecret",
        "decryptSymmetric",
        "decryptSymmetricUtf8",
        "deriveKey",
        "deriveShake256",
        "encapsulateSecret",
        "encryptSymmetric",
        "generateDsaKeyPair",
        "generateKemKeyPair",
        "generateOtp",
        "generateSlhKeyPair",
        "hashOtp",
        "hashPassword",
        "hashQuantumSafe",
        "hexToBytes",
        "hmacSha3_512",
        "randomBytes",
        "seal",
        "signArchive",
        "signBytes",
        "signToken",
        "unseal",
        "unsealUtf8",
        "utf8ToBytes",
        "verifyArchive",
        "verifyBytes",
        "verifyOtp",
        "verifyPassword",
        "verifyToken",
        "zeroize",
      ]
    `);
  });

  it("has one entry point per module, and each is part of the root", async () => {
    expect(Object.keys(pkg.exports).sort()).toEqual([".", ...modules.map((m) => `./${m}`)].sort());
    for (const name of modules) {
      expect(pkg.exports[`./${name}`]).toEqual({
        types: `./dist/${name}.d.ts`,
        default: `./dist/${name}.js`,
      });
      const module = (await import(`../../src/${name}.ts`)) as Record<string, unknown>;
      expect(Object.keys(module).length).toBeGreaterThan(0);
      expect(api).toMatchObject(module);
    }
  });

  it("depends on the two noble packages only", () => {
    expect(Object.keys(pkg.dependencies)).toEqual(["@noble/hashes", "@noble/post-quantum"]);
  });

  it("imports only approved primitives", () => {
    const files = readdirSync(new URL("src/", root), { recursive: true, encoding: "utf8" });
    const imports = files
      .filter((file) => file.endsWith(".ts"))
      .flatMap((file) => {
        const source = readFileSync(new URL(`src/${file.replaceAll("\\", "/")}`, root), "utf8");
        return [...source.matchAll(/^(?:import|export|\}) .*from "([^".][^"]*)"/gm)];
      })
      .map((match) => match[1]);
    expect([...new Set(imports)].sort()).toEqual([
      "@noble/hashes/argon2.js",
      "@noble/hashes/hkdf.js",
      "@noble/hashes/hmac.js",
      "@noble/hashes/sha3.js",
      "@noble/hashes/utils.js",
      "@noble/post-quantum/ml-dsa.js",
      "@noble/post-quantum/ml-kem.js",
      "@noble/post-quantum/slh-dsa.js",
    ]);
  });
});
