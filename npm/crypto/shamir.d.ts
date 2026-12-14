/**
 * MIT-licensed Neotales Shamir secret sharing implementation.
 * GF(256) arithmetic uses the AES polynomial and generator 3.
 */
import { type Bytes } from "./utils.ts";
/** A single Shamir share: a 1-based x-coordinate and share-value bytes. */
export interface ShamirShare {
    /** Share index in `1..255`; must be unique within one split. */
    readonly index: number;
    /** Share value bytes, one per secret byte. */
    readonly value: Bytes;
}
/** Maximum secret length accepted by one split (8 MiB). */
export declare const MAX_SHAMIR_SECRET_BYTES: number;
/** Maximum total share bytes one split may produce (64 MiB). */
export declare const MAX_SHAMIR_TOTAL_BYTES: number;
/**
 * Splits non-empty secret bytes into shares recoverable with `threshold` shares.
 *
 * Threshold and split identity are not encoded or authenticated in each share;
 * retain those facts out of band and authenticate shares independently. GF(256)
 * table lookups and JavaScript execution are not guaranteed constant-time.
 * With no provider, fresh cryptographically secure Web Crypto entropy is used.
 * A supplied provider must return fresh, independently generated CSPRNG bytes
 * on every call; deterministic providers are for tests only. It is called once
 * per secret byte with `threshold - 1`; correctly sized, non-overlapping results
 * transfer to this function and are wiped after copying.
 *
 * @param secret Non-empty secret bytes to split (at most `MAX_SHAMIR_SECRET_BYTES`).
 * @param threshold Number of shares needed to reconstruct the secret (`2..255`).
 * @param shareCount Number of shares to produce (`threshold..255`).
 * @param randomProvider Optional CSPRNG hook returning exactly `threshold - 1` bytes per call.
 * @returns Frozen shares carrying 1-based indexes and copied values.
 * @throws {TypeError} If `secret` is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED`, `CRYPTO_SHAMIR_SHARED`, or `CRYPTO_LIMIT` for detached/shared buffers or size limits.
 * @throws {RangeError} If the secret is empty or the threshold/share count is invalid.
 * @throws {Error} If `randomProvider` returns the wrong length or overlapping bytes.
 * @example
 * ```ts
 * import { shamirCombine, shamirSplit } from "@neotales/crypto";
 * const shares = shamirSplit(new Uint8Array([1, 2, 3, 4]), 2, 3);
 * const secret = shamirCombine(shares.slice(0, 2), 2);
 * ```
 */
export declare function shamirSplit(secret: Uint8Array, threshold: number, shareCount: number, randomProvider?: (length: number) => Uint8Array): ShamirShare[];
/**
 * Reconstructs a secret from shares using Lagrange interpolation.
 *
 * Duplicate indexes are rejected. Shares must come from one split and meet its
 * original threshold. This function cannot establish that shares belong
 * together or detect tampering. GF(256) table lookups and JavaScript execution
 * are not guaranteed constant-time.
 *
 * @param shares Shares from one split, with unique indexes and equal lengths.
 * @param threshold Optional original threshold to validate the share count.
 * @returns The reconstructed secret bytes.
 * @throws {TypeError} If a share value is not a byte-sized array view.
 * @throws {CryptoError} With `CRYPTO_DETACHED` or `CRYPTO_SHAMIR_SHARED` for detached/shared share buffers.
 * @throws {RangeError} If the threshold, indexes, share count, or lengths are invalid.
 * @example
 * ```ts
 * import { shamirCombine, shamirSplit } from "@neotales/crypto";
 * const shares = shamirSplit(new Uint8Array([9, 8, 7]), 2, 3);
 * const secret = shamirCombine(shares.slice(0, 2), 2);
 * ```
 */
export declare function shamirCombine(shares: readonly ShamirShare[], threshold?: number): Bytes;
