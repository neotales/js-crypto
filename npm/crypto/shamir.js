/**
 * MIT-licensed Neotales Shamir secret sharing implementation.
 * GF(256) arithmetic uses the AES polynomial and generator 3.
 */
import { assertAttachedBytes, assertNotSharedBuffer, wipeBytes, } from "./utils.js";
import { CryptoError } from "./errors.js";
const MAX_ENTROPY_BYTES = 65_536;
const exp = new Uint8Array(510);
const log = new Uint8Array(256);
function rawMultiply(left, right) {
    let result = 0;
    while (right) {
        if (right & 1)
            result ^= left;
        left <<= 1;
        if (left & 0x100)
            left ^= 0x11b;
        right >>= 1;
    }
    return result & 255;
}
let generator = 1;
for (let index = 0; index < 255; index++) {
    exp[index] = generator;
    log[generator] = index;
    generator = rawMultiply(generator, 3);
}
for (let index = 255; index < exp.length; index++) {
    exp[index] = exp[index - 255];
}
function multiply(left, right) {
    return left === 0 || right === 0 ? 0 : exp[log[left] + log[right]];
}
function divide(left, right) {
    if (right === 0)
        throw new RangeError("GF(256) division by zero.");
    return left === 0 ? 0 : exp[(log[left] - log[right] + 255) % 255];
}
function evaluate(coefficients, x) {
    let result = 0;
    for (let index = coefficients.length - 1; index >= 0; index--) {
        result = multiply(result, x) ^ coefficients[index];
    }
    return result & 255;
}
function viewsOverlap(left, right) {
    return left.buffer === right.buffer &&
        left.byteOffset < right.byteOffset + right.byteLength &&
        right.byteOffset < left.byteOffset + left.byteLength;
}
/** Maximum secret length accepted by one split (8 MiB). */
export const MAX_SHAMIR_SECRET_BYTES = 8 * 1024 * 1024;
/** Maximum total share bytes one split may produce (64 MiB). */
export const MAX_SHAMIR_TOTAL_BYTES = 64 * 1024 * 1024;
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
export function shamirSplit(secret, threshold, shareCount, randomProvider) {
    assertAttachedBytes(secret);
    assertNotSharedBuffer(secret);
    if (!secret.length)
        throw new RangeError("Shamir secret must not be empty.");
    if (secret.length > MAX_SHAMIR_SECRET_BYTES) {
        throw new CryptoError("CRYPTO_LIMIT", "Shamir secret exceeds the 8 MiB limit.");
    }
    if (Number.isInteger(shareCount) && shareCount >= 1 &&
        secret.length * shareCount > MAX_SHAMIR_TOTAL_BYTES) {
        throw new CryptoError("CRYPTO_LIMIT", "Shamir shares exceed the 64 MiB limit.");
    }
    if (!Number.isInteger(threshold) || threshold < 2) {
        throw new RangeError("Shamir threshold must be at least two.");
    }
    if (!Number.isInteger(shareCount) || shareCount < threshold || shareCount > 255) {
        throw new RangeError("Shamir share count is invalid.");
    }
    const shares = [];
    const coefficients = new Uint8Array(threshold);
    const noiseLength = threshold - 1;
    const preservedOnFailure = new Set();
    let completed = false;
    try {
        for (let index = 0; index < shareCount; index++) {
            shares.push(Object.freeze({
                index: index + 1,
                value: new Uint8Array(secret.length),
            }));
        }
        if (randomProvider === undefined) {
            const bytesPerBatch = Math.floor(MAX_ENTROPY_BYTES / noiseLength);
            for (let offset = 0; offset < secret.length; offset += bytesPerBatch) {
                const byteCount = Math.min(bytesPerBatch, secret.length - offset);
                const entropy = new Uint8Array(byteCount * noiseLength);
                try {
                    globalThis.crypto.getRandomValues(entropy);
                    for (let byteOffset = 0; byteOffset < byteCount; byteOffset++) {
                        const byteIndex = offset + byteOffset;
                        coefficients[0] = secret[byteIndex];
                        const noiseOffset = byteOffset * noiseLength;
                        for (let index = 0; index < noiseLength; index++) {
                            coefficients[index + 1] = entropy[noiseOffset + index];
                        }
                        for (const share of shares) {
                            share.value[byteIndex] = evaluate(coefficients, share.index);
                        }
                    }
                }
                finally {
                    wipeBytes(entropy);
                }
            }
        }
        else {
            for (let byteIndex = 0; byteIndex < secret.length; byteIndex++) {
                coefficients[0] = secret[byteIndex];
                const generated = randomProvider(noiseLength);
                if (generated.length !== noiseLength) {
                    throw new Error("Random provider returned the wrong length.");
                }
                const overlappingShares = shares.filter((share) => viewsOverlap(generated, share.value));
                if (viewsOverlap(generated, secret) || overlappingShares.length > 0) {
                    for (const share of overlappingShares) {
                        preservedOnFailure.add(share.value);
                    }
                    throw new Error("Random provider returned overlapping bytes.");
                }
                coefficients.set(generated, 1);
                wipeBytes(generated);
                for (const share of shares) {
                    share.value[byteIndex] = evaluate(coefficients, share.index);
                }
            }
        }
        completed = true;
        return shares;
    }
    finally {
        wipeBytes(coefficients);
        if (!completed) {
            for (const share of shares) {
                if (!preservedOnFailure.has(share.value))
                    wipeBytes(share.value);
            }
        }
    }
}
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
export function shamirCombine(shares, threshold) {
    if (threshold !== undefined &&
        (!Number.isInteger(threshold) || threshold < 2 || shares.length < threshold)) {
        throw new RangeError("Shamir threshold is invalid for the supplied shares.");
    }
    for (const share of shares) {
        assertAttachedBytes(share.value);
        assertNotSharedBuffer(share.value);
    }
    if (shares.length < 2) {
        throw new RangeError("At least two Shamir shares are required.");
    }
    const length = shares[0].value.length;
    const seen = new Uint8Array(256);
    for (const share of shares) {
        if (!Number.isInteger(share.index) || share.index < 1 || share.index > 255 ||
            seen[share.index]) {
            throw new RangeError("Shamir share indexes must be unique and non-zero.");
        }
        seen[share.index] = 1;
        if (share.value.length !== length) {
            throw new RangeError("Shamir shares must have equal lengths.");
        }
    }
    const secret = new Uint8Array(length);
    const basisWeights = new Uint8Array(shares.length);
    let completed = false;
    try {
        for (let i = 0; i < shares.length; i++) {
            let basis = 1;
            for (let j = 0; j < shares.length; j++) {
                if (i !== j) {
                    basis = multiply(basis, divide(shares[j].index, shares[i].index ^ shares[j].index));
                }
            }
            basisWeights[i] = basis;
        }
        for (let byteIndex = 0; byteIndex < length; byteIndex++) {
            let result = 0;
            for (let i = 0; i < shares.length; i++) {
                result ^= multiply(shares[i].value[byteIndex], basisWeights[i]);
            }
            secret[byteIndex] = result & 255;
        }
        completed = true;
        return secret;
    }
    finally {
        wipeBytes(basisWeights);
        if (!completed)
            wipeBytes(secret);
    }
}
