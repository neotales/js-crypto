/** MIT-licensed Neotales byte helpers. */
import { CryptoError } from "./errors.js";
export function wipeBytes(...values) {
    for (const value of values) {
        value?.fill(0);
    }
}
export function isDetached(bytes) {
    const buf = bytes.buffer;
    return buf.detached === true;
}
/** Reject detached buffers (silently empty in JS) before reading them. */
export function assertAttachedBytes(bytes) {
    // ArrayBuffer.isView (not `instanceof Uint8Array`) so Node Buffer views pass
    // even if a host/test has replaced the global Uint8Array constructor.
    if (!ArrayBuffer.isView(bytes) || bytes.BYTES_PER_ELEMENT !== 1) {
        throw new TypeError("Expected a Uint8Array.");
    }
    if (isDetached(bytes))
        throw new CryptoError("CRYPTO_DETACHED", "Byte buffer is detached.");
}
export function assertNotSharedBuffer(bytes) {
    const SAB = globalThis.SharedArrayBuffer;
    if (typeof SAB === "function" && bytes.buffer instanceof SAB) {
        throw new CryptoError("CRYPTO_SHAMIR_SHARED", "SharedArrayBuffer-backed shares are not supported.");
    }
}
export const MAX_RANDOM_BYTES = 8_388_608;
export function randomBytes(length) {
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_RANDOM_BYTES) {
        throw new RangeError("Random length is invalid.");
    }
    const result = new Uint8Array(length);
    const getRandomValues = globalThis.crypto?.getRandomValues?.bind(globalThis.crypto);
    if (typeof getRandomValues !== "function") {
        throw new CryptoError("CRYPTO_RANDOM", "A cryptographically secure random source is unavailable.");
    }
    try {
        for (let offset = 0; offset < length; offset += 65536) {
            getRandomValues(result.subarray(offset, Math.min(offset + 65536, length)));
        }
    }
    catch (e) {
        wipeBytes(result);
        throw new CryptoError("CRYPTO_RANDOM", "Random generation failed.", { cause: e });
    }
    return result;
}
