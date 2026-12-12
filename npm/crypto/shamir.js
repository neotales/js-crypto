/**
 * MIT-licensed Neotales Shamir secret sharing implementation.
 * GF(256) arithmetic uses the AES polynomial and generator 3.
 */
import { randomBytes, wipeBytes } from "./utils.js";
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
for (let index = 255; index < exp.length; index++)
    exp[index] = exp[index - 255];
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
/**
 * Splits non-empty secret bytes into shares recoverable with `threshold` shares.
 * Threshold and split identity are not encoded or authenticated in each share;
 * retain those facts out of band and authenticate shares independently. GF(256)
 * table lookups and JavaScript execution are not guaranteed constant-time.
 */
export function shamirSplit(secret, threshold, shareCount, randomProvider = randomBytes) {
    if (!secret.length)
        throw new RangeError("Shamir secret must not be empty.");
    if (!Number.isInteger(threshold) || threshold < 2)
        throw new RangeError("Shamir threshold must be at least two.");
    if (!Number.isInteger(shareCount) || shareCount < threshold || shareCount > 255) {
        throw new RangeError("Shamir share count is invalid.");
    }
    const shares = Array.from({ length: shareCount }, (_, index) => ({
        index: index + 1,
        value: new Uint8Array(secret.length),
    }));
    const coefficients = new Uint8Array(threshold);
    const noise = new Uint8Array(threshold - 1);
    try {
        for (let byteIndex = 0; byteIndex < secret.length; byteIndex++) {
            coefficients[0] = secret[byteIndex];
            const generated = randomProvider(noise.length);
            if (generated.length !== noise.length)
                throw new Error("Random provider returned the wrong length.");
            noise.set(generated);
            wipeBytes(generated);
            coefficients.set(noise, 1);
            for (const share of shares)
                share.value[byteIndex] = evaluate(coefficients, share.index);
            wipeBytes(noise);
        }
        return shares;
    }
    finally {
        wipeBytes(coefficients, noise);
    }
}
/**
 * Reconstructs using Lagrange interpolation; duplicate indexes are rejected.
 * Shares must come from one split and meet its original threshold. This function
 * cannot establish that shares belong together or detect tampering.
 * GF(256) table lookups and JavaScript execution are not guaranteed constant-time.
 */
export function shamirCombine(shares) {
    if (shares.length < 2)
        throw new RangeError("At least two Shamir shares are required.");
    const length = shares[0].value.length;
    const seen = new Uint8Array(256);
    for (const share of shares) {
        if (!Number.isInteger(share.index) || share.index < 1 || share.index > 255 || seen[share.index]) {
            throw new RangeError("Shamir share indexes must be unique and non-zero.");
        }
        seen[share.index] = 1;
        if (share.value.length !== length)
            throw new RangeError("Shamir shares must have equal lengths.");
    }
    const secret = new Uint8Array(length);
    for (let byteIndex = 0; byteIndex < length; byteIndex++) {
        let result = 0;
        for (let i = 0; i < shares.length; i++) {
            let basis = 1;
            for (let j = 0; j < shares.length; j++) {
                if (i !== j)
                    basis = multiply(basis, divide(shares[j].index, shares[i].index ^ shares[j].index));
            }
            result ^= multiply(shares[i].value[byteIndex], basis);
        }
        secret[byteIndex] = result & 255;
    }
    return secret;
}
