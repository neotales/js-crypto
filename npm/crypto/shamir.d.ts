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
 */
export declare function shamirSplit(secret: Bytes, threshold: number, shareCount: number, randomProvider?: (length: number) => Bytes): ShamirShare[];
/**
 * Reconstructs using Lagrange interpolation; duplicate indexes are rejected.
 * Shares must come from one split and meet its original threshold. This function
 * cannot establish that shares belong together or detect tampering.
 * GF(256) table lookups and JavaScript execution are not guaranteed constant-time.
 */
export declare function shamirCombine(shares: readonly ShamirShare[]): Bytes;
