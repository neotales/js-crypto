/**
 * ChaCha20, Salsa20, and IETF ChaCha20-Poly1305.
 * Stream ciphers are unauthenticated: use the AEAD API for new encryption formats.
 */
import type { Bytes } from "./utils.ts";
import { assertAttachedBytes } from "./utils.ts";
import { CryptoError } from "./errors.ts";
import { asciiBytes } from "./text.ts";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";

const rotl = (value: number, count: number): number =>
  (value << count | value >>> (32 - count)) >>> 0;
const read32 = (bytes: Uint8Array, offset: number): number =>
  (bytes[offset] | bytes[offset + 1] << 8 | bytes[offset + 2] << 16 |
    bytes[offset + 3] << 24) >>> 0;
const write32 = (bytes: Uint8Array, offset: number, value: number): void => {
  bytes[offset] = value;
  bytes[offset + 1] = value >>> 8;
  bytes[offset + 2] = value >>> 16;
  bytes[offset + 3] = value >>> 24;
};
function length(value: Uint8Array, size: number, name: string): void {
  if (value.length !== size) {
    throw new RangeError(`${name} must be ${size} bytes.`);
  }
}
const SIGMA32 = asciiBytes("expand 32-byte k");
const SIGMA16 = asciiBytes("expand 16-byte k");
function concat(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(
    parts.reduce((sum, part) => sum + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function chachaBlock(
  key: Uint8Array,
  nonce: Uint8Array,
  counter: number,
): Bytes {
  length(key, 32, "ChaCha20 key");
  length(nonce, 12, "ChaCha20 nonce");
  if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
    throw new RangeError("ChaCha20 block counter is out of range.");
  }
  const constants = SIGMA32;
  const initial = new Uint32Array(16);
  for (let i = 0; i < 4; i++) initial[i] = read32(constants, i * 4);
  for (let i = 0; i < 8; i++) initial[i + 4] = read32(key, i * 4);
  initial[12] = counter;
  for (let i = 0; i < 3; i++) initial[i + 13] = read32(nonce, i * 4);
  const state = initial.slice();
  const qr = (a: number, b: number, c: number, d: number): void => {
    state[a] = (state[a] + state[b]) >>> 0;
    state[d] = rotl(state[d] ^ state[a], 16);
    state[c] = (state[c] + state[d]) >>> 0;
    state[b] = rotl(state[b] ^ state[c], 12);
    state[a] = (state[a] + state[b]) >>> 0;
    state[d] = rotl(state[d] ^ state[a], 8);
    state[c] = (state[c] + state[d]) >>> 0;
    state[b] = rotl(state[b] ^ state[c], 7);
  };
  for (let round = 0; round < 10; round++) {
    qr(0, 4, 8, 12);
    qr(1, 5, 9, 13);
    qr(2, 6, 10, 14);
    qr(3, 7, 11, 15);
    qr(0, 5, 10, 15);
    qr(1, 6, 11, 12);
    qr(2, 7, 8, 13);
    qr(3, 4, 9, 14);
  }
  const result = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    write32(result, i * 4, (state[i] + initial[i]) >>> 0);
  }
  state.fill(0);
  initial.fill(0);
  return result;
}

/**
 * XORs bytes with IETF ChaCha20 keystream; this primitive provides no authentication.
 * `key` is 32 bytes and `nonce` is 12 bytes. Never reuse a nonce with the same key.
 * `counter` is an unsigned 32-bit block index; each block is 64 bytes. The request
 * must fit through block 0xffffffff, inclusive. This allocates an output as large
 * as `input`; callers must keep it within the runtime's typed-array allocation limit.
 *
 * @param key 32-byte ChaCha20 key.
 * @param nonce 12-byte nonce; never reuse it with the same key.
 * @param input Bytes to encrypt or decrypt.
 * @param counter Starting 32-bit block index, default `0`.
 * @returns Ciphertext or plaintext bytes with independent storage.
 * @throws {RangeError} If key/nonce lengths or the counter are invalid or the counter is exhausted.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for detached input buffers.
 * @example
 * ```ts
 * import { chacha20 } from "@neotales/crypto";
 * const key = new Uint8Array(32);
 * const nonce = new Uint8Array(12);
 * const ciphertext = chacha20(key, nonce, new TextEncoder().encode("secret"));
 * ```
 */
export function chacha20(
  key: Uint8Array,
  nonce: Uint8Array,
  input: Uint8Array,
  counter = 0,
): Bytes {
  assertAttachedBytes(key);
  assertAttachedBytes(nonce);
  assertAttachedBytes(input);
  length(key, 32, "ChaCha20 key");
  length(nonce, 12, "ChaCha20 nonce");
  if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
    throw new RangeError("ChaCha20 counter is out of range.");
  }
  const output = new Uint8Array(input.length);
  for (let offset = 0; offset < input.length; offset += 64) {
    const blockCounter = counter + offset / 64;
    if (blockCounter > 0xffffffff) {
      throw new RangeError("ChaCha20 counter exhausted.");
    }
    const stream = chachaBlock(key, nonce, blockCounter);
    try {
      for (let i = 0; i < Math.min(64, input.length - offset); i++) {
        output[offset + i] = input[offset + i] ^ stream[i];
      }
    } finally {
      stream.fill(0);
    }
  }
  return output;
}

/**
 * XORs bytes with Salsa20/20 keystream; this primitive provides no authentication.
 * `key` is 16 or 32 bytes and `nonce` is 8 bytes. Never reuse a nonce with the same key.
 * `counter` is the starting 64-byte block index. JavaScript numbers are only exact
 * through `Number.MAX_SAFE_INTEGER`, so higher counters are not supported. The call
 * allocates an output as large as `input`; callers must keep it within runtime limits.
 *
 * @param key 16- or 32-byte Salsa20 key.
 * @param nonce 8-byte nonce; never reuse it with the same key.
 * @param input Bytes to encrypt or decrypt.
 * @param counter Starting 64-byte block index, default `0`.
 * @returns Ciphertext or plaintext bytes with independent storage.
 * @throws {RangeError} If the key/nonce length or counter is invalid or the counter is exhausted.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for detached input buffers.
 * @example
 * ```ts
 * import { salsa20 } from "@neotales/crypto";
 * const key = new Uint8Array(32);
 * const nonce = new Uint8Array(8);
 * const ciphertext = salsa20(key, nonce, new TextEncoder().encode("secret"));
 * ```
 */
export function salsa20(
  key: Uint8Array,
  nonce: Uint8Array,
  input: Uint8Array,
  counter = 0,
): Bytes {
  assertAttachedBytes(key);
  assertAttachedBytes(nonce);
  assertAttachedBytes(input);
  if (key.length !== 16 && key.length !== 32) {
    throw new RangeError("Salsa20 key must be 16 or 32 bytes.");
  }
  length(nonce, 8, "Salsa20 nonce");
  if (!Number.isSafeInteger(counter) || counter < 0) {
    throw new RangeError("Salsa20 counter is invalid.");
  }
  const sigma = key.length === 32 ? SIGMA32 : SIGMA16;
  const output = new Uint8Array(input.length);
  for (let offset = 0; offset < input.length; offset += 64) {
    const blockCounter = counter + offset / 64;
    if (
      !Number.isSafeInteger(blockCounter) || blockCounter > 0xffffffffffffffff
    ) throw new RangeError("Salsa20 counter exhausted.");
    const s = new Uint32Array(16);
    s[0] = read32(sigma, 0);
    s[5] = read32(sigma, 4);
    s[10] = read32(sigma, 8);
    s[15] = read32(sigma, 12);
    for (let i = 0; i < 4; i++) {
      s[1 + i] = read32(key, i * 4);
      s[11 + i] = read32(key, (key.length === 32 ? 16 : 0) + i * 4);
    }
    s[6] = read32(nonce, 0);
    s[7] = read32(nonce, 4);
    s[8] = blockCounter >>> 0;
    s[9] = Math.floor(blockCounter / 0x100000000) >>> 0;
    const initial = s.slice();
    const q = (a: number, b: number, c: number, d: number): void => {
      s[b] ^= rotl((s[a] + s[d]) >>> 0, 7);
      s[c] ^= rotl((s[b] + s[a]) >>> 0, 9);
      s[d] ^= rotl((s[c] + s[b]) >>> 0, 13);
      s[a] ^= rotl((s[d] + s[c]) >>> 0, 18);
    };
    for (let r = 0; r < 10; r++) {
      q(0, 4, 8, 12);
      q(5, 9, 13, 1);
      q(10, 14, 2, 6);
      q(15, 3, 7, 11);
      q(0, 1, 2, 3);
      q(5, 6, 7, 4);
      q(10, 11, 8, 9);
      q(15, 12, 13, 14);
    }
    for (let i = 0; i < Math.min(64, input.length - offset); i++) {
      const word = i >>> 2;
      output[offset + i] = input[offset + i] ^
        ((s[word] + initial[word]) >>> (8 * (i & 3)) & 255);
    }
    s.fill(0);
    initial.fill(0);
  }
  return output;
}

/**
 * Encrypts and authenticates with RFC 8439 ChaCha20-Poly1305; output is ciphertext followed by its 16-byte tag.
 * `key` is 32 bytes; `nonce` is 12 bytes and must never repeat under the same key.
 * The internal ChaCha block counter starts at 1, leaving at most 0xffffffff data
 * blocks (64 bytes each). Output allocation is proportional to plaintext size and
 * remains subject to the runtime's typed-array limit. Inputs are borrowed
 * synchronously, never modified, and may be non-overlapping views of shared
 * storage. Do not mutate shared input memory concurrently with this call. The
 * returned bytes have independent storage. Wrong key or nonce lengths throw
 * `RangeError`; other backend validation failures propagate. JavaScript
 * execution is not guaranteed constant-time.
 *
 * @param key 32-byte ChaCha20-Poly1305 key.
 * @param nonce 12-byte nonce; never reuse it with the same key.
 * @param plaintext Plaintext bytes to encrypt.
 * @param aad Optional associated data authenticated but not encrypted.
 * @returns Ciphertext followed by its 16-byte authentication tag.
 * @throws {RangeError} If key/nonce lengths are wrong.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for detached input buffers.
 * @example
 * ```ts
 * import { chacha20Poly1305Encrypt } from "@neotales/crypto";
 * const sealed = chacha20Poly1305Encrypt(new Uint8Array(32), new Uint8Array(12), new Uint8Array(3));
 * ```
 */
export function chacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(),
): Bytes {
  assertAttachedBytes(key);
  assertAttachedBytes(nonce);
  assertAttachedBytes(plaintext);
  assertAttachedBytes(aad);
  length(key, 32, "ChaCha20-Poly1305 key");
  length(nonce, 12, "ChaCha20-Poly1305 nonce");
  // Noble consumes these borrowed views synchronously and allocates its own output.
  return chacha20poly1305(key, nonce, aad).encrypt(plaintext);
}

/**
 * Authenticates before decrypting; rejects truncated or modified ciphertext.
 * `key` is 32 bytes and `nonce` is 12 bytes; the nonce must match the encryption
 * call and must not be reused under the same key. Inputs are borrowed
 * synchronously, never modified, and may be non-overlapping views of shared
 * storage. Do not mutate shared input memory concurrently with this call. The
 * returned bytes have independent storage. Wrong key or nonce lengths and
 * ciphertext shorter than the 16-byte tag throw `RangeError`; an authentication
 * failure throws `Error` with message `ChaCha20-Poly1305 authentication failed.`
 * Other backend validation failures propagate. JavaScript execution is not
 * guaranteed constant-time.
 *
 * @param key 32-byte ChaCha20-Poly1305 key.
 * @param nonce 12-byte nonce used for encryption.
 * @param input Ciphertext followed by its 16-byte authentication tag.
 * @param aad Optional associated data supplied at encryption time.
 * @returns Decrypted plaintext bytes with independent storage.
 * @throws {RangeError} If key/nonce lengths are wrong or the input is shorter than the tag.
 * @throws {CryptoError} With `CRYPTO_AUTH` when authentication fails, or `CRYPTO_DETACHED` for detached buffers.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @example
 * ```ts
 * import { chacha20Poly1305Decrypt, chacha20Poly1305Encrypt } from "@neotales/crypto";
 * const key = new Uint8Array(32);
 * const nonce = new Uint8Array(12);
 * const sealed = chacha20Poly1305Encrypt(key, nonce, new Uint8Array(3));
 * const plaintext = chacha20Poly1305Decrypt(key, nonce, sealed);
 * ```
 */
export function chacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  input: Uint8Array,
  aad: Uint8Array = new Uint8Array(),
): Bytes {
  assertAttachedBytes(key);
  assertAttachedBytes(nonce);
  assertAttachedBytes(input);
  assertAttachedBytes(aad);
  length(key, 32, "ChaCha20-Poly1305 key");
  length(nonce, 12, "ChaCha20-Poly1305 nonce");
  if (input.length < 16) {
    throw new RangeError("ChaCha20-Poly1305 input is truncated.");
  }
  try {
    return chacha20poly1305(key, nonce, aad).decrypt(input);
  } catch (error) {
    // Noble 2.5.0's ChaCha20-Poly1305 tag comparison throws exactly this error.
    if (error instanceof Error && error.message === "invalid tag") {
      throw new CryptoError(
        "CRYPTO_AUTH",
        "ChaCha20-Poly1305 authentication failed.",
        { cause: error },
      );
    }
    throw error;
  }
}
