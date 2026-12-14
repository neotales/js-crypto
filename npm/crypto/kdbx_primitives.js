import { cbc, ecb } from "@noble/ciphers/aes.js";
import { argon2d as nobleArgon2d, argon2dAsync as nobleArgon2dAsync, argon2id as nobleArgon2id, argon2idAsync as nobleArgon2idAsync, } from "@noble/hashes/argon2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { sha256 as nobleSha256, sha512 as nobleSha512 } from "@noble/hashes/sha2.js";
import { assertAttachedBytes } from "./utils.js";
import { CryptoError } from "./errors.js";
import { utf8Encode } from "./text.js";
import { chacha20, salsa20 } from "./stream_ciphers.js";
/** Clear byte buffers owned by the caller. */
export function wipeBytes(...values) {
    for (const value of values)
        value?.fill(0);
}
/** Return SHA-256 of `data` without modifying it. */
export function sha256Sync(data) {
    assertAttachedBytes(data);
    return nobleSha256(data);
}
/** Synchronous SHA-256 (preferred unsuffixed name). */
export const sha256 = sha256Sync;
/** Return SHA-512 of `data` without modifying it. */
export function sha512Sync(data) {
    assertAttachedBytes(data);
    return nobleSha512(data);
}
/** Synchronous SHA-512 (preferred unsuffixed name). */
export const sha512 = sha512Sync;
/** Return HMAC-SHA-1 of `data`. */
export function hmacSha1(key, data) {
    assertAttachedBytes(key);
    assertAttachedBytes(data);
    return hmac(sha1, key, data);
}
/** Return HMAC-SHA-256 of `data`. */
export function hmacSha256(key, data) {
    assertAttachedBytes(key);
    assertAttachedBytes(data);
    return hmac(nobleSha256, key, data);
}
/** Return HMAC-SHA-512 of `data`. */
export function hmacSha512(key, data) {
    assertAttachedBytes(key);
    assertAttachedBytes(data);
    return hmac(nobleSha512, key, data);
}
/** Synchronous HMAC-SHA-256 compatibility alias. */
export const hmacSha256Sync = hmacSha256;
/** Synchronous HMAC-SHA-512 compatibility alias. */
export const hmacSha512Sync = hmacSha512;
/**
 * Apply the KeePass AES-KDF to a 32-byte composite key.
 * Costs are capped at ten million rounds. The result is SHA-256 of the
 * transformed key; inputs are not modified. Yields to the event loop every
 * 2,048 rounds; at the maximum cost this still takes substantial time.
 */
export async function aesKdf(key, seed, rounds) {
    if (key.length !== 32 || seed.length !== 32) {
        throw new RangeError("KeePass AES-KDF key and seed must each be 32 bytes");
    }
    if (!Number.isSafeInteger(rounds) || rounds < 1 || rounds > 10_000_000) {
        throw new RangeError("KeePass AES-KDF rounds must be from 1 to 10000000");
    }
    const transformed = Uint8Array.from(key);
    try {
        for (let round = 0; round < rounds; round++) {
            const encrypted = ecb(seed, { disablePadding: true }).encrypt(transformed);
            transformed.set(encrypted);
            wipeBytes(encrypted);
            if ((round + 1) % 2_048 === 0) {
                await new Promise((resolve) => setTimeout(resolve, 0));
            }
        }
        return nobleSha256(transformed);
    }
    finally {
        wipeBytes(transformed);
    }
}
/**
 * Derive a KeePass Argon2d/Argon2id key. Costs are bounded to 100 iterations,
 * 64 MiB memory, 16 lanes and 64 output bytes to limit attacker-controlled work.
 */
export function argon2(password, salt, options = {}) {
    const prepared = prepareArgon2(password, salt, options);
    try {
        return prepared.variant === "argon2d"
            ? nobleArgon2d(prepared.password, prepared.salt, prepared.options)
            : nobleArgon2id(prepared.password, prepared.salt, prepared.options);
    }
    finally {
        wipeBytes(prepared.password, prepared.salt);
    }
}
/**
 * Derive a KeePass Argon2d/Argon2id key while periodically yielding to the
 * event loop. Prefer this over {@link argon2} for UI and server event-loop use.
 * It has the same bounded parameters and defaults (3 iterations, 64 MiB,
 * one lane, 32-byte output); each scheduled work slice is at most about 10 ms.
 */
export async function argon2Async(password, salt, options = {}) {
    const prepared = prepareArgon2(password, salt, options);
    const asyncOptions = { ...prepared.options, asyncTick: 10 };
    try {
        return prepared.variant === "argon2d"
            ? await nobleArgon2dAsync(prepared.password, prepared.salt, asyncOptions)
            : await nobleArgon2idAsync(prepared.password, prepared.salt, asyncOptions);
    }
    finally {
        wipeBytes(prepared.password, prepared.salt);
    }
}
function prepareArgon2(password, salt, options) {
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
    if (!Number.isSafeInteger(parallelism) || parallelism < 1 || parallelism > 16) {
        throw new RangeError("Argon2 parallelism must be from 1 to 16");
    }
    if (!Number.isSafeInteger(memoryKiB) || memoryKiB < 8 * parallelism ||
        memoryKiB > 65_536) {
        throw new RangeError("Argon2 memory must be between 8 KiB per lane and 64 MiB");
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
/** Encrypt AES-CBC using PKCS#7 padding; CBC is unauthenticated. */
export async function aesCbcEncrypt(key, iv, plaintext) {
    assertAttachedBytes(key);
    assertAttachedBytes(iv);
    assertAttachedBytes(plaintext);
    return cbc(key, iv).encrypt(plaintext);
}
/** Decrypt AES-CBC with PKCS#7 padding; callers must authenticate ciphertext separately. */
export async function aesCbcDecrypt(key, iv, ciphertext) {
    assertAttachedBytes(key);
    assertAttachedBytes(iv);
    assertAttachedBytes(ciphertext);
    return cbc(key, iv).decrypt(ciphertext);
}
/** Stateful ChaCha20 stream interface for KeePass protected values. */
export class ChaCha20StreamCipher {
    offset = 0;
    disposed = false;
    key;
    nonce;
    /** Create a protected-value stream with a 32-byte key and 12-byte nonce. */
    constructor(key, nonce) {
        assertAttachedBytes(key);
        assertAttachedBytes(nonce);
        if (key.length !== 32 || nonce.length !== 12) {
            throw new RangeError("ChaCha20 requires a 32-byte key and 12-byte nonce");
        }
        this.key = Uint8Array.from(key);
        this.nonce = Uint8Array.from(nonce);
    }
    /** XOR the next keystream bytes into `data`; mutates the supplied buffer. */
    transform(data) {
        if (this.disposed)
            throw new CryptoError("CRYPTO_CLOSED", "ChaCha20 stream is disposed");
        assertAttachedBytes(data);
        let done = 0;
        while (done < data.length) {
            const withinBlock = this.offset % 64;
            const take = Math.min(64 - withinBlock, data.length - done);
            const scratch = new Uint8Array(withinBlock + take);
            try {
                const stream = chacha20(this.key, this.nonce, scratch, Math.floor(this.offset / 64));
                try {
                    for (let i = 0; i < take; i++)
                        data[done + i] ^= stream[withinBlock + i];
                }
                finally {
                    wipeBytes(stream);
                }
            }
            finally {
                wipeBytes(scratch);
            }
            this.offset += take;
            done += take;
        }
    }
    [Symbol.dispose]() { this.dispose(); }
    /** Wipe the owned key and nonce. */
    dispose() {
        this.disposed = true;
        wipeBytes(this.key, this.nonce);
    }
}
/** Stateful Salsa20 stream interface for KeePass protected values. */
export class Salsa20StreamCipher {
    offset = 0;
    disposed = false;
    key;
    nonce;
    /** Create a protected-value stream with a 16/32-byte key and 8-byte nonce. */
    constructor(key, nonce) {
        assertAttachedBytes(key);
        assertAttachedBytes(nonce);
        if ((key.length !== 16 && key.length !== 32) || nonce.length !== 8) {
            throw new RangeError("Salsa20 requires a 16/32-byte key and 8-byte nonce");
        }
        this.key = Uint8Array.from(key);
        this.nonce = Uint8Array.from(nonce);
    }
    /** XOR the next keystream bytes into `data`; mutates the supplied buffer. */
    transform(data) {
        if (this.disposed)
            throw new CryptoError("CRYPTO_CLOSED", "Salsa20 stream is disposed");
        assertAttachedBytes(data);
        let done = 0;
        while (done < data.length) {
            const withinBlock = this.offset % 64;
            const take = Math.min(64 - withinBlock, data.length - done);
            const scratch = new Uint8Array(withinBlock + take);
            try {
                const stream = salsa20(this.key, this.nonce, scratch, Math.floor(this.offset / 64));
                try {
                    for (let i = 0; i < take; i++)
                        data[done + i] ^= stream[withinBlock + i];
                }
                finally {
                    wipeBytes(stream);
                }
            }
            finally {
                wipeBytes(scratch);
            }
            this.offset += take;
            done += take;
        }
    }
    [Symbol.dispose]() { this.dispose(); }
    /** Wipe the owned key and nonce. */
    dispose() {
        this.disposed = true;
        wipeBytes(this.key, this.nonce);
    }
}
