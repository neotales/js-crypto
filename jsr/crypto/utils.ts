/** MIT-licensed Neotales byte helpers. */
import { CryptoError } from "./errors.ts";

/** Byte array backed by an ordinary ArrayBuffer. */
export type Bytes = Uint8Array<ArrayBuffer>;

export function wipeBytes(
  ...values: ({ fill(value: number): void } | undefined)[]
): void {
  for (const value of values) {
    value?.fill(0);
  }
}

export function isDetached(bytes: Uint8Array): boolean {
  const buf = bytes.buffer as { detached?: boolean };
  return buf.detached === true;
}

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
export function assertAttachedBytes(bytes: Uint8Array): void {
  // ArrayBuffer.isView (not `instanceof Uint8Array`) so Node Buffer views pass
  // even if a host/test has replaced the global Uint8Array constructor.
  if (
    !ArrayBuffer.isView(bytes) || (bytes as Uint8Array).BYTES_PER_ELEMENT !== 1
  ) {
    throw new TypeError("Expected a Uint8Array.");
  }
  if (isDetached(bytes)) {
    throw new CryptoError("CRYPTO_DETACHED", "Byte buffer is detached.");
  }
}

export function assertNotSharedBuffer(bytes: Uint8Array): void {
  const SAB = (globalThis as { SharedArrayBuffer?: unknown }).SharedArrayBuffer;
  if (
    typeof SAB === "function" &&
    bytes.buffer instanceof (SAB as new (...a: unknown[]) => object)
  ) {
    throw new CryptoError(
      "CRYPTO_SHAMIR_SHARED",
      "SharedArrayBuffer-backed shares are not supported.",
    );
  }
}

/** Maximum bytes accepted by one `randomBytes` call (8,388,608 bytes). */
export const MAX_RANDOM_BYTES = 8_388_608;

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
export function randomBytes(length: number): Bytes {
  if (
    !Number.isSafeInteger(length) || length < 0 || length > MAX_RANDOM_BYTES
  ) {
    throw new RangeError("Random length is invalid.");
  }
  const result = new Uint8Array(length);
  const getRandomValues = (globalThis.crypto as Crypto | undefined)
    ?.getRandomValues?.bind(globalThis.crypto);
  if (typeof getRandomValues !== "function") {
    throw new CryptoError(
      "CRYPTO_RANDOM",
      "A cryptographically secure random source is unavailable.",
    );
  }
  try {
    for (let offset = 0; offset < length; offset += 65536) {
      getRandomValues(
        result.subarray(offset, Math.min(offset + 65536, length)),
      );
    }
  } catch (e) {
    wipeBytes(result);
    throw new CryptoError("CRYPTO_RANDOM", "Random generation failed.", {
      cause: e,
    });
  }
  return result;
}
