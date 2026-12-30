# @itsaorg/kavacha-pqc

## 0.1.0

### ✨ Minor Changes

- f7a2452: ✨ First version of kavacha-pqc

  - [✨ Added](#-added)
  - [📌 Good to know](#-good-to-know)

  #### ✨ Added
  - 🔒 seal and unseal: ML-KEM-768 and ML-KEM-1024 with HKDF-SHA3-512 and AES-256-GCM
  - ✍️ signBytes and verifyBytes: ML-DSA-65 and ML-DSA-87
  - 🎫 signToken and verifyToken: short-lived tokens with required issuer, audience and expiry
  - 🏛️ signArchive and verifyArchive: SLH-DSA-SHAKE-128f and 256f for long-term records
  - 🔑 hashPassword with Argon2id, one-time codes, SHA3-512, SHAKE256 and HMAC-SHA3-512

  #### 📌 Good to know
  - ⚠️ Neither this package nor @noble/post-quantum has had an independent audit
