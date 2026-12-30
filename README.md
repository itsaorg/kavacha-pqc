# @itsaorg/kavacha-pqc

Post-quantum cryptography for Cloudflare Workers, Node.js 22+ and browsers, in pure TypeScript. It encrypts, signs, issues tokens and hashes passwords with functions that are hard to use wrongly.

- **Standards only:** ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), SHA-3 (FIPS 202) and AES-256-GCM. No RSA, ECDSA, EdDSA or ECDH. Passwords use Argon2id (RFC 9106), because NIST has no memory-hard password hash.
- **No native code:** it builds on [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) and WebCrypto.
- **Versioned output:** every envelope, signature and token starts with `kv1.<algorithm>`. Unknown or swapped headers are refused before any cryptography runs.

> [!WARNING]
> Nobody has audited this package, and `@noble/post-quantum` has had no independent audit either, only one by its own author. `@noble/hashes` was audited by Cure53 in 2022, at version 1.0.0. This is not a FIPS-validated module. Read [the limits](#-limits) before you protect real data with it.

## 🗂️ Table Of Contents

- [🚀 Install](#-install)
- [🧭 Which function do I need](#-which-function-do-i-need)
- [🔒 Encrypt database fields](#-encrypt-database-fields)
- [🎫 Issue and verify tokens](#-issue-and-verify-tokens)
- [🏛️ Sign invoices and records](#️-sign-invoices-and-records)
- [🔑 Passwords and one-time codes](#-passwords-and-one-time-codes)
- [🚨 Errors](#-errors)
- [📏 Sizes and speed](#-sizes-and-speed)
- [🧱 Limits](#-limits)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)

## 🚀 Install

```bash
npm install @itsaorg/kavacha-pqc
```

Import from the root, or from one module: `/kem`, `/dsa`, `/slh`, `/sym`, `/token`, `/hash` or `/encoding`. In browsers, WebCrypto needs HTTPS or localhost.

## 🧭 Which function do I need

| I want to                              | Function                               | Algorithm                               |
| -------------------------------------- | -------------------------------------- | --------------------------------------- |
| Encrypt so that one key owner can read | `seal`, `unseal`                       | ML-KEM-768 or ML-KEM-1024 + AES-256-GCM |
| Encrypt with a key both sides have     | `encryptSymmetric`, `decryptSymmetric` | AES-256-GCM                             |
| Agree on a session key (WebRTC)        | `encapsulateSecret`, `deriveKey`       | ML-KEM, HKDF-SHA3-512                   |
| Sign messages and webhooks             | `signBytes`, `verifyBytes`             | ML-DSA-65 or ML-DSA-87                  |
| Log services or users in               | `signToken`, `verifyToken`             | ML-DSA-65 or ML-DSA-87                  |
| Sign records for many years            | `signArchive`, `verifyArchive`         | SLH-DSA-SHAKE-128f or 256f              |
| Store passwords                        | `hashPassword`, `verifyPassword`       | Argon2id                                |
| Fingerprint data, chain an audit log   | `hashQuantumSafe`, `hmacSha3_512`      | SHA3-512                                |

You choose the variant when you create the key pair. After that the key decides, so you can't label a signature with the wrong algorithm.

## 🔒 Encrypt database fields

`aad` ties a value to its place. A value that somebody copies to another row no longer opens.

```ts
import { generateKemKeyPair, seal, unsealUtf8 } from "@itsaorg/kavacha-pqc";

const { publicKeyB64, secretKeyB64 } = generateKemKeyPair(); // once; keep the secret key in a vault

const stored = await seal(publicKeyB64, "ABCDE1234F", { aad: "users:42:pan" });
const pan = await unsealUtf8(secretKeyB64, stored, "users:42:pan");
```

A service that only writes needs just the public key. `seal` hides the data but does not say who sealed it.

## 🎫 Issue and verify tokens

```ts
import { generateDsaKeyPair, signToken, verifyToken } from "@itsaorg/kavacha-pqc";

const { publicKeyB64, secretKeyB64 } = generateDsaKeyPair();

const token = signToken(
  secretKeyB64,
  { role: "admin" },
  { issuer: "auth", audience: "billing", subject: "user-42", expiresInSeconds: 300 },
);

const claims = verifyToken<{ role: string }>(publicKeyB64, token, {
  issuer: "auth",
  audience: "billing",
  clockToleranceSeconds: 5,
});
console.log(claims.sub, claims.role); // user-42 admin
```

`verifyToken` throws on every bad token. Anybody can read the claims, so put no secrets in them. A token has at least 4.6 KB: it does not fit in a cookie, and some proxies need a higher header limit.

## 🏛️ Sign invoices and records

```ts
import { generateSlhKeyPair, signArchive, verifyArchive } from "@itsaorg/kavacha-pqc";

const { publicKeyB64, secretKeyB64 } = generateSlhKeyPair();

const invoice = JSON.stringify({ number: "GST-2026-001", total: "11800.00" });
const signature = signArchive(secretKeyB64, invoice);

if (!verifyArchive(publicKeyB64, invoice, signature)) {
  throw new Error("The invoice was changed");
}
```

Store the exact bytes that you signed. JSON written again with another key order is another document. The signature holds no time: put the date in the record. Ask a lawyer whether your law accepts these signatures.

## 🔑 Passwords and one-time codes

```ts
import {
  generateOtp,
  hashOtp,
  hashPassword,
  verifyOtp,
  verifyPassword,
} from "@itsaorg/kavacha-pqc";

const pepper = "replace-with-32-or-more-random-characters"; // from a secret store, not the database

const passwordHash = await hashPassword("correct horse battery", pepper);
const passwordOk = await verifyPassword("correct horse battery", passwordHash, pepper);

const otp = generateOtp(); // send this to the user
const otpHash = hashOtp(otp, "login:user-42", pepper); // store this
const otpOk = verifyOtp(otp, otpHash, "login:user-42", pepper);
```

Your code must expire a one-time code, delete it after use and limit the tries.

## 🚨 Errors

Every failure is a `KavachaPqcError` with a `code`. Messages never hold keys or data.

| Code                    | Meaning                                                           |
| ----------------------- | ----------------------------------------------------------------- |
| `INVALID_ENVELOPE`      | Not a `kv1` value, or damaged beyond reading                      |
| `UNSUPPORTED_ALGORITHM` | The header names an algorithm that is not allowed here            |
| `INVALID_KEY_LENGTH`    | The key belongs to another variant, or a secret is too short      |
| `DECRYPTION_FAILED`     | Wrong key, wrong `aad` or changed data; it does not say which one |
| `SIGNATURE_INVALID`     | The token signature does not match                                |
| `TOKEN_EXPIRED`         | The token is past `exp`                                           |
| `TOKEN_CLAIMS_INVALID`  | Wrong issuer or audience, or missing or reserved claims           |
| `INVALID_ARGUMENT`      | Any other bad input, such as text that is not base64url           |

`verifyBytes`, `verifyArchive`, `verifyPassword` and `verifyOtp` return `false` for a mismatch, and throw only when the input can't be valid at all.

## 📏 Sizes and speed

Text sizes in base64url. Times are from one Windows laptop with Node.js 26, so take them as a rough guide.

| Function                     | Output         | Time   |
| ---------------------------- | -------------- | ------ |
| `signToken`, ML-DSA-65       | 4.6 KB or more | few ms |
| `signToken`, ML-DSA-87       | 6.4 KB or more | few ms |
| `signArchive`, SHAKE-128f    | 23 KB          | 0.1 s  |
| `signArchive`, SHAKE-256f    | 66 KB          | 0.3 s  |
| `hashPassword`, default cost | 0.1 KB         | 0.1 s  |

**Cloudflare Workers:** `hashPassword`, `verifyPassword` and `signArchive` need far more than the 10 ms of CPU time that the Free plan allows. Use them on the Paid plan.

## 🧱 Limits

- **Timing:** JavaScript can't promise constant time. If attackers can run code on the same machine, use a native, reviewed library.
- **Memory:** the package overwrites its secret buffers after use. Base64url keys, passwords and other strings can't be wiped, and the runtime may keep copies.
- **No hybrid mode:** `seal` relies on ML-KEM alone, without a classical algorithm next to it. Some agencies advise a hybrid during the transition.
- **`SLH-DSA-SHAKE-128f` is NIST category 1.** Choose `SLH-DSA-SHAKE-256f` where a rule asks for category 5.
- **Installed code:** `@noble/post-quantum` brings `@noble/curves` along, which holds classical algorithms. This package never imports it, and bundlers leave it out.

## 🤝 Contributing

See [CONTRIBUTING](https://github.com/itsaorg/kavacha-pqc/blob/main/.github/CONTRIBUTING.md). Report vulnerabilities in private, as [SECURITY](https://github.com/itsaorg/kavacha-pqc/blob/main/.github/SECURITY.md) describes.

## 📄 License

[Apache-2.0](LICENSE)
