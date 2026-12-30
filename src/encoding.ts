/** ==============================================================
 * 🔤 Encoding and byte helpers
 * ---------------------------------------------------------------
 * UTF-8, base64url and hex without Node's Buffer, plus random
 * bytes, constant-time comparison and wiping.
 *
 * HOW TO RUN:
 *   import { bytesToBase64Url } from "@itsaorg/kavacha-pqc/encoding";
 *
 * ---------------------------------------------------------------
 * Copyright 2026 Astitv Singh <https://github.com/astitvsingh>.
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================== */

import { isBytes } from "@noble/hashes/utils.js";
import { KavachaPqcError } from "./errors.js";

const BASE64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_CODES = Uint8Array.from(BASE64URL, (char) => char.charCodeAt(0));
const BASE64URL_VALUES = new Uint8Array(128).fill(255);
BASE64URL_CODES.forEach((code, value) => {
  BASE64URL_VALUES[code] = value;
});

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** `getRandomValues` refuses more than this in one call. */
const RANDOM_CHUNK = 65_536;

function assertBytes(value: Uint8Array): void {
  if (!isBytes(value)) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "Expected a Uint8Array");
  }
}

function assertString(value: string): void {
  if (typeof value !== "string") {
    throw new KavachaPqcError("INVALID_ARGUMENT", "Expected a string");
  }
}

/** Encodes text as UTF-8. */
export function utf8ToBytes(str: string): Uint8Array {
  assertString(str);
  return encoder.encode(str);
}

/** Decodes UTF-8. Throws `INVALID_ARGUMENT` on malformed input instead of replacing it. */
export function bytesToUtf8(bytes: Uint8Array): string {
  assertBytes(bytes);
  try {
    return decoder.decode(bytes);
  } catch {
    throw new KavachaPqcError("INVALID_ARGUMENT", "The bytes are not valid UTF-8");
  }
}

/** Encodes bytes as base64url without padding (RFC 4648, section 5). */
export function bytesToBase64Url(bytes: Uint8Array): string {
  assertBytes(bytes);
  const out = new Uint8Array(Math.ceil((bytes.length * 4) / 3));
  let buffer = 0;
  let bits = 0;
  let index = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out[index++] = BASE64URL_CODES[(buffer >> bits) & 63] ?? 0;
    }
  }
  if (bits > 0) {
    out[index] = BASE64URL_CODES[(buffer << (6 - bits)) & 63] ?? 0;
  }
  const text = decoder.decode(out);
  out.fill(0);
  return text;
}

/**
 * Decodes base64url without padding.
 *
 * Strict: padding, whitespace, `+`, `/`, impossible lengths and unused trailing bits
 * that are not zero all throw `INVALID_ARGUMENT`. So each byte string has one encoding only.
 */
export function base64UrlToBytes(b64url: string): Uint8Array {
  assertString(b64url);
  const out = new Uint8Array(Math.floor((b64url.length * 3) / 4));
  let buffer = 0;
  let bits = 0;
  let index = 0;
  let invalid = b64url.length % 4 === 1;
  for (let i = 0; i < b64url.length; i++) {
    const value = BASE64URL_VALUES[b64url.charCodeAt(i)] ?? 255;
    invalid ||= value === 255;
    buffer = ((buffer << 6) | value) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[index++] = (buffer >> bits) & 255;
    }
  }
  if (invalid || (buffer & ((1 << bits) - 1)) !== 0) {
    out.fill(0);
    throw new KavachaPqcError("INVALID_ARGUMENT", "The text is not valid unpadded base64url");
  }
  return out;
}

/** Encodes bytes as lowercase hex. */
export function bytesToHex(bytes: Uint8Array): string {
  assertBytes(bytes);
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

/** Decodes hex in either case. Throws `INVALID_ARGUMENT` on anything else. */
export function hexToBytes(hex: string): Uint8Array {
  assertString(hex);
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "The text is not valid hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Compares two byte strings without stopping at the first difference.
 *
 * Different lengths return `false` at once: the length is not secret. JavaScript engines
 * give no hard timing guarantee, so this is best effort, as in every JavaScript library.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  assertBytes(a);
  assertBytes(b);
  if (a.length !== b.length) {
    return false;
  }
  let difference = 0;
  for (let i = 0; i < a.length; i++) {
    difference |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return difference === 0;
}

/** Returns `length` bytes from the secure random generator of the runtime. */
export function randomBytes(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new KavachaPqcError("INVALID_ARGUMENT", "The length must be a whole number, 0 or more");
  }
  const out = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += RANDOM_CHUNK) {
    globalThis.crypto.getRandomValues(out.subarray(offset, offset + RANDOM_CHUNK));
  }
  return out;
}

/**
 * Overwrites buffers with zeros and skips `undefined`.
 *
 * It wipes these buffers only. Copies made by the runtime, and strings such as
 * base64url keys, stay in memory until garbage collection.
 */
export function zeroize(...buffers: (Uint8Array | undefined)[]): void {
  for (const buffer of buffers) {
    buffer?.fill(0);
  }
}
