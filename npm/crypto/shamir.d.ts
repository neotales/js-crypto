/**
 * MIT-licensed Neotales Shamir secret sharing implementation.
 * GF(256) arithmetic uses the AES polynomial and generator 3.
 */
import { type Bytes } from "./utils.ts";
export interface ShamirShare {
    readonly index: number;
    readonly value: Bytes;
}
/**
 * Splits non-empty secret bytes into shares recoverable with `threshold` shares.
 * Threshold and split identity are not encoded or authenticated in each share;
 * retain those facts out of band and authenticate shares independently. GF(256)
 * table lookups and JavaScript execution are not guaranteed constant-time.
 * With no provider, fresh cryptographically secure Web Crypto entropy is used.
 * A supplied provider must return fresh, independently generated CSPRNG bytes
 * on every call; deterministic providers are for tests only. It is called once
 * per secret byte with `threshold - 1`. Correctly sized, non-overlapping results
 * transfer to this function and are wiped after copying. A result that overlaps
 * `secret` or an output share is rejected before wiping to avoid clobbering
 * caller-owned views.
 */
export declare const MAX_SHAMIR_SECRET_BYTES: number;
export declare const MAX_SHAMIR_TOTAL_BYTES: number;
export declare function shamirSplit(secret: Uint8Array, threshold: number, shareCount: number, randomProvider?: (length: number) => Uint8Array): ShamirShare[];
/**
 * Reconstructs using Lagrange interpolation; duplicate indexes are rejected.
 * Shares must come from one split and meet its original threshold. This function
 * cannot establish that shares belong together or detect tampering.
 * GF(256) table lookups and JavaScript execution are not guaranteed constant-time.
 */
export declare function shamirCombine(shares: readonly ShamirShare[], threshold?: number): Bytes;
