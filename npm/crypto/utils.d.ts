/** Byte array backed by an ordinary ArrayBuffer. */
export type Bytes = Uint8Array<ArrayBuffer>;
export declare function wipeBytes(...values: ({
    fill(value: number): void;
} | undefined)[]): void;
export declare function isDetached(bytes: Uint8Array): boolean;
/**
 * Reject detached buffers (silently empty in JS) before reading them.
 *
 * @param bytes Byte view to validate.
 * @throws {TypeError} If the input is not a byte-sized array view.
 * @throws {CryptoError} With code `CRYPTO_DETACHED` if its buffer is detached.
 * @example
 * ```ts
 * import { assertAttachedBytes } from "@neotales/crypto";
 * assertAttachedBytes(new Uint8Array(1));
 * ```
 */
export declare function assertAttachedBytes(bytes: Uint8Array): void;
export declare function assertNotSharedBuffer(bytes: Uint8Array): void;
/** Maximum bytes accepted by one `randomBytes` call (8,388,608 bytes). */
export declare const MAX_RANDOM_BYTES = 8388608;
/**
 * Generate bytes using the platform cryptographically secure random source.
 *
 * @param length Number of bytes, from zero through `MAX_RANDOM_BYTES`.
 * @returns A fresh byte array.
 * @throws {RangeError} If length is not a safe integer in range.
 * @throws {CryptoError} With code `CRYPTO_RANDOM` if the random source is unavailable or fails.
 * @example
 * ```ts
 * import { randomBytes } from "@neotales/crypto";
 * const nonce = randomBytes(12);
 * ```
 */
export declare function randomBytes(length: number): Bytes;
