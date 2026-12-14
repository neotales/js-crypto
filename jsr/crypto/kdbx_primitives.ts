import { cbc, ecb } from "@noble/ciphers/aes.js";
import {
  argon2d as nobleArgon2d,
  argon2dAsync as nobleArgon2dAsync,
  argon2id as nobleArgon2id,
  argon2idAsync as nobleArgon2idAsync,
} from "@noble/hashes/argon2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha1 } from "@noble/hashes/legacy.js";
import {
  sha256 as nobleSha256,
  sha512 as nobleSha512,
} from "@noble/hashes/sha2.js";
import type { Bytes } from "./utils.ts";
import { assertAttachedBytes } from "./utils.ts";
import { CryptoError } from "./errors.ts";
import { utf8Encode } from "./text.ts";
import { chacha20, salsa20 } from "./stream_ciphers.ts";

export type { Bytes };

/**
 * Clear byte buffers owned by the caller by filling them with zeroes.
 *
 * @param values Byte buffers to wipe; `undefined` values are ignored.
 * @example
 * ```ts
 * import { wipeBytes } from "@neotales/crypto";
 * const key = new Uint8Array(32);
 * wipeBytes(key);
 * ```
 */
export function wipeBytes(
  ...values: (Uint8Array<ArrayBufferLike> | undefined)[]
): void {
  for (const value of values) value?.fill(0);
}

/**
 * Compute SHA-256 of `data` without modifying it.
 *
 * @param data Bytes to hash.
 * @returns 32-byte SHA-256 digest.
 * @throws {TypeError} If `data` is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { sha256Sync } from "@neotales/crypto";
 * const digest = sha256Sync(new TextEncoder().encode("message"));
 * ```
 */
export function sha256Sync(data: Uint8Array): Bytes {
  assertAttachedBytes(data);
  return nobleSha256(data);
}
/**
 * Synchronous SHA-256 (preferred unsuffixed name).
 *
 * @param data Bytes to hash.
 * @returns 32-byte SHA-256 digest.
 * @throws {TypeError} If `data` is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { sha256 } from "@neotales/crypto";
 * const digest = sha256(new Uint8Array([1, 2, 3]));
 * ```
 */
export const sha256 = sha256Sync;

/**
 * Compute SHA-512 of `data` without modifying it.
 *
 * @param data Bytes to hash.
 * @returns 64-byte SHA-512 digest.
 * @throws {TypeError} If `data` is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { sha512Sync } from "@neotales/crypto";
 * const digest = sha512Sync(new Uint8Array([4, 5, 6]));
 * ```
 */
export function sha512Sync(data: Uint8Array): Bytes {
  assertAttachedBytes(data);
  return nobleSha512(data);
}
/**
 * Synchronous SHA-512 (preferred unsuffixed name).
 *
 * @param data Bytes to hash.
 * @returns 64-byte SHA-512 digest.
 * @throws {TypeError} If `data` is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { sha512 } from "@neotales/crypto";
 * const digest = sha512(new Uint8Array([7, 8, 9]));
 * ```
 */
export const sha512 = sha512Sync;

/**
 * Compute HMAC-SHA-1 of `data` (legacy KDBX compatibility).
 *
 * @param key HMAC key bytes.
 * @param data Message bytes.
 * @returns 20-byte HMAC-SHA-1 tag.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { hmacSha1 } from "@neotales/crypto";
 * const tag = hmacSha1(new Uint8Array(4), new Uint8Array([1, 2]));
 * ```
 */
export function hmacSha1(key: Uint8Array, data: Uint8Array): Bytes {
  assertAttachedBytes(key);
  assertAttachedBytes(data);
  return hmac(sha1, key, data);
}

/**
 * Compute HMAC-SHA-256 of `data`.
 *
 * @param key HMAC key bytes.
 * @param data Message bytes.
 * @returns 32-byte HMAC-SHA-256 tag.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { hmacSha256 } from "@neotales/crypto";
 * const tag = hmacSha256(new Uint8Array(4), new Uint8Array([1, 2]));
 * ```
 */
export function hmacSha256(key: Uint8Array, data: Uint8Array): Bytes {
  assertAttachedBytes(key);
  assertAttachedBytes(data);
  return hmac(nobleSha256, key, data);
}

/**
 * Compute HMAC-SHA-512 of `data`.
 *
 * @param key HMAC key bytes.
 * @param data Message bytes.
 * @returns 64-byte HMAC-SHA-512 tag.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { hmacSha512 } from "@neotales/crypto";
 * const tag = hmacSha512(new Uint8Array(4), new Uint8Array([1, 2]));
 * ```
 */
export function hmacSha512(key: Uint8Array, data: Uint8Array): Bytes {
  assertAttachedBytes(key);
  assertAttachedBytes(data);
  return hmac(nobleSha512, key, data);
}

/**
 * Synchronous HMAC-SHA-256 compatibility alias.
 *
 * @param key HMAC key bytes.
 * @param data Message bytes.
 * @returns 32-byte HMAC-SHA-256 tag.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { hmacSha256Sync } from "@neotales/crypto";
 * const tag = hmacSha256Sync(new Uint8Array(4), new Uint8Array([1, 2]));
 * ```
 */
export const hmacSha256Sync = hmacSha256;
/**
 * Synchronous HMAC-SHA-512 compatibility alias.
 *
 * @param key HMAC key bytes.
 * @param data Message bytes.
 * @returns 64-byte HMAC-SHA-512 tag.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { hmacSha512Sync } from "@neotales/crypto";
 * const tag = hmacSha512Sync(new Uint8Array(4), new Uint8Array([1, 2]));
 * ```
 */
export const hmacSha512Sync = hmacSha512;

/**
 * Apply the KeePass AES-KDF to a 32-byte composite key.
 * Costs are capped at ten million rounds. The result is SHA-256 of the
 * transformed key; inputs are not modified. Yields to the event loop every
 * 2,048 rounds; at the maximum cost this still takes substantial time.
 *
 * @param key 32-byte composite key.
 * @param seed 32-byte AES-KDF seed.
 * @param rounds Number of AES-256-ECB rounds (`1..10_000_000`).
 * @returns 32-byte derived key (SHA-256 of the transformed key).
 * @throws {RangeError} If `key`/`seed` are not 32 bytes or `rounds` is out of range.
 * @example
 * ```ts
 * import { aesKdf } from "@neotales/crypto";
 * const derived = await aesKdf(new Uint8Array(32), new Uint8Array(32), 600_000);
 * ```
 */
export async function aesKdf(
  key: Uint8Array,
  seed: Uint8Array,
  rounds: number,
): Promise<Bytes> {
  if (key.length !== 32 || seed.length !== 32) {
    throw new RangeError("KeePass AES-KDF key and seed must each be 32 bytes");
  }
  if (!Number.isSafeInteger(rounds) || rounds < 1 || rounds > 10_000_000) {
    throw new RangeError("KeePass AES-KDF rounds must be from 1 to 10000000");
  }
  const transformed = Uint8Array.from(key);
  try {
    for (let round = 0; round < rounds; round++) {
      const encrypted = ecb(seed, { disablePadding: true }).encrypt(
        transformed,
      );
      transformed.set(encrypted);
      wipeBytes(encrypted);
      if ((round + 1) % 2_048 === 0) {
        await new Promise<void>((resolve) => setTimeout(resolve, 0));
      }
    }
    return nobleSha256(transformed);
  } finally {
    wipeBytes(transformed);
  }
}

/** Options for the bounded KeePass Argon2 key derivation. */
export interface Argon2Options {
  /** Argon2 variant. Defaults to Argon2id. */
  variant?: "argon2d" | "argon2id";
  /** Time cost. Defaults to 3 and is limited to 100. */
  iterations?: number;
  /** Memory cost in KiB. Defaults to 65,536 and is limited to 65,536. */
  memoryKiB?: number;
  /** Parallelism lanes. Defaults to 1 and is limited to 16. */
  parallelism?: number;
  /** Output size in bytes. Defaults to 32 and is limited to 64. */
  tagLength?: number;
  /** Argon2 associated data; not modified. */
  associatedData?: Uint8Array;
  /** Argon2 secret input; not modified. */
  knownSecret?: Uint8Array;
}

/**
 * Derive a KeePass Argon2d/Argon2id key. Costs are bounded to 100 iterations,
 * 64 MiB memory, 16 lanes and 64 output bytes to limit attacker-controlled work.
 *
 * @param password Password bytes or a UTF-8 string.
 * @param salt Salt of at least 8 bytes.
 * @param options Optional bounded Argon2 parameters.
 * @returns Derived key bytes (`tagLength`, default 32).
 * @throws {RangeError} If the variant, salt, iterations, lanes, memory, or tag length is out of range.
 * @example
 * ```ts
 * import { argon2 } from "@neotales/crypto";
 * const key = argon2("password", new Uint8Array(16));
 * ```
 */
export function argon2(
  password: Uint8Array | string,
  salt: Uint8Array,
  options: Argon2Options = {},
): Bytes {
  const prepared = prepareArgon2(password, salt, options);
  try {
    return prepared.variant === "argon2d"
      ? nobleArgon2d(prepared.password, prepared.salt, prepared.options)
      : nobleArgon2id(prepared.password, prepared.salt, prepared.options);
  } finally {
    wipeBytes(prepared.password, prepared.salt);
  }
}

/**
 * Derive a KeePass Argon2d/Argon2id key while periodically yielding to the
 * event loop. Prefer this over {@link argon2} for UI and server event-loop use.
 * It has the same bounded parameters and defaults (3 iterations, 64 MiB,
 * one lane, 32-byte output); each scheduled work slice is at most about 10 ms.
 *
 * @param password Password bytes or a UTF-8 string.
 * @param salt Salt of at least 8 bytes.
 * @param options Optional bounded Argon2 parameters.
 * @returns Derived key bytes (`tagLength`, default 32).
 * @throws {RangeError} If the variant, salt, iterations, lanes, memory, or tag length is out of range.
 * @example
 * ```ts
 * import { argon2Async } from "@neotales/crypto";
 * const key = await argon2Async("password", new Uint8Array(16));
 * ```
 */
export async function argon2Async(
  password: Uint8Array | string,
  salt: Uint8Array,
  options: Argon2Options = {},
): Promise<Bytes> {
  const prepared = prepareArgon2(password, salt, options);
  const asyncOptions = { ...prepared.options, asyncTick: 10 };
  try {
    return prepared.variant === "argon2d"
      ? await nobleArgon2dAsync(prepared.password, prepared.salt, asyncOptions)
      : await nobleArgon2idAsync(
        prepared.password,
        prepared.salt,
        asyncOptions,
      );
  } finally {
    wipeBytes(prepared.password, prepared.salt);
  }
}

function prepareArgon2(
  password: Uint8Array | string,
  salt: Uint8Array,
  options: Argon2Options,
): {
  variant: "argon2d" | "argon2id";
  password: Bytes;
  salt: Bytes;
  options: {
    t: number;
    m: number;
    p: number;
    dkLen: number;
    version: number;
    maxmem: number;
    key?: Uint8Array;
    personalization?: Uint8Array;
  };
} {
  const iterations = options.iterations ?? 3;
  const memoryKiB = options.memoryKiB ?? 65_536;
  const parallelism = options.parallelism ?? 1;
  const tagLength = options.tagLength ?? 32;
  const variant = options.variant ?? "argon2id";
  if (variant !== "argon2d" && variant !== "argon2id") {
    throw new RangeError("Argon2 variant must be argon2d or argon2id");
  }
  if (salt.length < 8) {
    throw new RangeError("Argon2 salt must be at least 8 bytes");
  }
  if (!Number.isSafeInteger(iterations) || iterations < 1 || iterations > 100) {
    throw new RangeError("Argon2 iterations must be from 1 to 100");
  }
  if (
    !Number.isSafeInteger(parallelism) || parallelism < 1 || parallelism > 16
  ) {
    throw new RangeError("Argon2 parallelism must be from 1 to 16");
  }
  if (
    !Number.isSafeInteger(memoryKiB) || memoryKiB < 8 * parallelism ||
    memoryKiB > 65_536
  ) {
    throw new RangeError(
      "Argon2 memory must be between 8 KiB per lane and 64 MiB",
    );
  }
  if (!Number.isSafeInteger(tagLength) || tagLength < 4 || tagLength > 64) {
    throw new RangeError("Argon2 output length must be from 4 to 64 bytes");
  }
  return {
    variant,
    password: typeof password === "string"
      ? utf8Encode(password)
      : Uint8Array.from(password),
    salt: Uint8Array.from(salt),
    options: {
      t: iterations,
      m: memoryKiB,
      p: parallelism,
      dkLen: tagLength,
      version: 0x13,
      maxmem: 65_536 * 1024,
      ...(options.knownSecret === undefined
        ? {}
        : { key: options.knownSecret }),
      ...(options.associatedData === undefined
        ? {}
        : { personalization: options.associatedData }),
    },
  };
}

/**
 * Encrypt AES-CBC using PKCS#7 padding; CBC is unauthenticated.
 *
 * @param key AES key (16, 24, or 32 bytes).
 * @param iv 16-byte initialization vector.
 * @param plaintext Bytes to encrypt.
 * @returns Ciphertext with PKCS#7 padding.
 * @throws {RangeError} If the key or IV length is unsupported.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { aesCbcEncrypt } from "@neotales/crypto";
 * const ciphertext = await aesCbcEncrypt(new Uint8Array(32), new Uint8Array(16), new Uint8Array(5));
 * ```
 */
export async function aesCbcEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
): Promise<Bytes> {
  assertAttachedBytes(key);
  assertAttachedBytes(iv);
  assertAttachedBytes(plaintext);
  return cbc(key, iv).encrypt(plaintext);
}

/**
 * Decrypt AES-CBC with PKCS#7 padding; callers must authenticate ciphertext separately.
 *
 * @param key AES key (16, 24, or 32 bytes).
 * @param iv 16-byte initialization vector.
 * @param ciphertext Ciphertext with PKCS#7 padding.
 * @returns Unpadded plaintext bytes.
 * @throws {RangeError} If the key, IV, or ciphertext length is invalid.
 * @throws {Error} If PKCS#7 padding is invalid.
 * @throws {TypeError} If an argument is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
 * @example
 * ```ts
 * import { aesCbcEncrypt, aesCbcDecrypt } from "@neotales/crypto";
 * const key = new Uint8Array(32);
 * const iv = new Uint8Array(16);
 * const plaintext = await aesCbcDecrypt(key, iv, await aesCbcEncrypt(key, iv, new Uint8Array(5)));
 * ```
 */
export async function aesCbcDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Bytes> {
  assertAttachedBytes(key);
  assertAttachedBytes(iv);
  assertAttachedBytes(ciphertext);
  return cbc(key, iv).decrypt(ciphertext);
}

/** Stateful ChaCha20 stream interface for KeePass protected values. */
export class ChaCha20StreamCipher {
  private offset = 0;
  private disposed = false;
  private readonly key: Bytes;
  private readonly nonce: Bytes;
  /** Create a protected-value stream with a 32-byte key and 12-byte nonce. */
  /**
   * Create a protected-value stream with a 32-byte key and 12-byte nonce.
   *
   * @param key 32-byte ChaCha20 key; copied, not retained by reference.
   * @param nonce 12-byte nonce; copied, not retained by reference.
   * @throws {RangeError} If the key or nonce length is wrong.
   * @throws {TypeError} If an argument is not a byte-sized array view.
   * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
   * @example
   * ```ts
   * import { ChaCha20StreamCipher } from "@neotales/crypto";
   * const stream = new ChaCha20StreamCipher(new Uint8Array(32), new Uint8Array(12));
   * ```
   */
  public constructor(key: Uint8Array, nonce: Uint8Array) {
    assertAttachedBytes(key);
    assertAttachedBytes(nonce);
    if (key.length !== 32 || nonce.length !== 12) {
      throw new RangeError("ChaCha20 requires a 32-byte key and 12-byte nonce");
    }
    this.key = Uint8Array.from(key);
    this.nonce = Uint8Array.from(nonce);
  }
  /**
   * XOR the next keystream bytes into `data`; mutates the supplied buffer.
   *
   * @param data Bytes to transform in place.
   * @throws {CryptoError} With `CRYPTO_CLOSED` after disposal, or `CRYPTO_DETACHED` for a detached buffer.
   * @throws {TypeError} If `data` is not a byte-sized array view.
   * @example
   * ```ts
   * import { ChaCha20StreamCipher } from "@neotales/crypto";
   * const stream = new ChaCha20StreamCipher(new Uint8Array(32), new Uint8Array(12));
   * const value = new Uint8Array(8);
   * stream.transform(value);
   * ```
   */
  public transform(data: Uint8Array): void {
    if (this.disposed) {
      throw new CryptoError("CRYPTO_CLOSED", "ChaCha20 stream is disposed");
    }
    assertAttachedBytes(data);
    let done = 0;
    while (done < data.length) {
      const withinBlock = this.offset % 64;
      const take = Math.min(64 - withinBlock, data.length - done);
      const scratch = new Uint8Array(withinBlock + take);
      try {
        const stream = chacha20(
          this.key,
          this.nonce,
          scratch,
          Math.floor(this.offset / 64),
        );
        try {
          for (let i = 0; i < take; i++) {
            data[done + i] ^= stream[withinBlock + i];
          }
        } finally {
          wipeBytes(stream);
        }
      } finally {
        wipeBytes(scratch);
      }
      this.offset += take;
      done += take;
    }
  }
  /**
   * Release the stream through explicit resource management.
   *
   * @example
   * ```ts
   * import { ChaCha20StreamCipher } from "@neotales/crypto";
   * using stream = new ChaCha20StreamCipher(new Uint8Array(32), new Uint8Array(12));
   * stream.transform(new Uint8Array(4));
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }
  /**
   * Wipe the owned key and nonce.
   *
   * @example
   * ```ts
   * import { ChaCha20StreamCipher } from "@neotales/crypto";
   * const stream = new ChaCha20StreamCipher(new Uint8Array(32), new Uint8Array(12));
   * stream.dispose();
   * ```
   */
  public dispose(): void {
    this.disposed = true;
    wipeBytes(this.key, this.nonce);
  }
}

/** Stateful Salsa20 stream interface for KeePass protected values. */
export class Salsa20StreamCipher {
  private offset = 0;
  private disposed = false;
  private readonly key: Bytes;
  private readonly nonce: Bytes;
  /**
   * Create a protected-value stream with a 16/32-byte key and 8-byte nonce.
   *
   * @param key 16- or 32-byte Salsa20 key; copied, not retained by reference.
   * @param nonce 8-byte nonce; copied, not retained by reference.
   * @throws {RangeError} If the key or nonce length is wrong.
   * @throws {TypeError} If an argument is not a byte-sized array view.
   * @throws {CryptoError} With `CRYPTO_DETACHED` for a detached buffer.
   * @example
   * ```ts
   * import { Salsa20StreamCipher } from "@neotales/crypto";
   * const stream = new Salsa20StreamCipher(new Uint8Array(32), new Uint8Array(8));
   * ```
   */
  public constructor(key: Uint8Array, nonce: Uint8Array) {
    assertAttachedBytes(key);
    assertAttachedBytes(nonce);
    if ((key.length !== 16 && key.length !== 32) || nonce.length !== 8) {
      throw new RangeError(
        "Salsa20 requires a 16/32-byte key and 8-byte nonce",
      );
    }
    this.key = Uint8Array.from(key);
    this.nonce = Uint8Array.from(nonce);
  }
  /**
   * XOR the next keystream bytes into `data`; mutates the supplied buffer.
   *
   * @param data Bytes to transform in place.
   * @throws {CryptoError} With `CRYPTO_CLOSED` after disposal, or `CRYPTO_DETACHED` for a detached buffer.
   * @throws {TypeError} If `data` is not a byte-sized array view.
   * @example
   * ```ts
   * import { Salsa20StreamCipher } from "@neotales/crypto";
   * const stream = new Salsa20StreamCipher(new Uint8Array(32), new Uint8Array(8));
   * const value = new Uint8Array(8);
   * stream.transform(value);
   * ```
   */
  public transform(data: Uint8Array): void {
    if (this.disposed) {
      throw new CryptoError("CRYPTO_CLOSED", "Salsa20 stream is disposed");
    }
    assertAttachedBytes(data);
    let done = 0;
    while (done < data.length) {
      const withinBlock = this.offset % 64;
      const take = Math.min(64 - withinBlock, data.length - done);
      const scratch = new Uint8Array(withinBlock + take);
      try {
        const stream = salsa20(
          this.key,
          this.nonce,
          scratch,
          Math.floor(this.offset / 64),
        );
        try {
          for (let i = 0; i < take; i++) {
            data[done + i] ^= stream[withinBlock + i];
          }
        } finally {
          wipeBytes(stream);
        }
      } finally {
        wipeBytes(scratch);
      }
      this.offset += take;
      done += take;
    }
  }
  /**
   * Release the stream through explicit resource management.
   *
   * @example
   * ```ts
   * import { Salsa20StreamCipher } from "@neotales/crypto";
   * using stream = new Salsa20StreamCipher(new Uint8Array(32), new Uint8Array(8));
   * stream.transform(new Uint8Array(4));
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }
  /**
   * Wipe the owned key and nonce.
   *
   * @example
   * ```ts
   * import { Salsa20StreamCipher } from "@neotales/crypto";
   * const stream = new Salsa20StreamCipher(new Uint8Array(32), new Uint8Array(8));
   * stream.dispose();
   * ```
   */
  public dispose(): void {
    this.disposed = true;
    wipeBytes(this.key, this.nonce);
  }
}
