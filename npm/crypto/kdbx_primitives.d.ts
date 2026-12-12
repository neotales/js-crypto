import type { Bytes } from "./utils.ts";
export type { Bytes };
/** Clear byte buffers owned by the caller. */
export declare function wipeBytes(...values: (Uint8Array<ArrayBufferLike> | undefined)[]): void;
/** Return SHA-256 of `data` without modifying it. */
export declare function sha256Sync(data: Bytes): Bytes;
/** Return SHA-512 of `data` without modifying it. */
export declare function sha512Sync(data: Bytes): Bytes;
/** Return HMAC-SHA-1 of `data`. */
export declare function hmacSha1(key: Bytes, data: Bytes): Bytes;
/** Return HMAC-SHA-256 of `data`. */
export declare function hmacSha256(key: Bytes, data: Bytes): Bytes;
/** Return HMAC-SHA-512 of `data`. */
export declare function hmacSha512(key: Bytes, data: Bytes): Bytes;
/** Synchronous HMAC-SHA-256 compatibility alias. */
export declare const hmacSha256Sync: typeof hmacSha256;
/** Synchronous HMAC-SHA-512 compatibility alias. */
export declare const hmacSha512Sync: typeof hmacSha512;
/**
 * Apply the KeePass AES-KDF to a 32-byte composite key.
 * Costs are capped at ten million rounds. The result is SHA-256 of the
 * transformed key; inputs are not modified. Yields to the event loop every
 * 2,048 rounds; at the maximum cost this still takes substantial time.
 */
export declare function aesKdf(key: Bytes, seed: Bytes, rounds: number): Promise<Bytes>;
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
    associatedData?: Bytes;
    /** Argon2 secret input; not modified. */
    knownSecret?: Bytes;
}
/**
 * Derive a KeePass Argon2d/Argon2id key. Costs are bounded to 100 iterations,
 * 64 MiB memory, 16 lanes and 64 output bytes to limit attacker-controlled work.
 */
export declare function argon2(password: Bytes | string, salt: Bytes, options?: Argon2Options): Bytes;
/**
 * Derive a KeePass Argon2d/Argon2id key while periodically yielding to the
 * event loop. Prefer this over {@link argon2} for UI and server event-loop use.
 * It has the same bounded parameters and defaults (3 iterations, 64 MiB,
 * one lane, 32-byte output); each scheduled work slice is at most about 10 ms.
 */
export declare function argon2Async(password: Bytes | string, salt: Bytes, options?: Argon2Options): Promise<Bytes>;
/** Encrypt AES-CBC using PKCS#7 padding; CBC is unauthenticated. */
export declare function aesCbcEncrypt(key: Bytes, iv: Bytes, plaintext: Bytes): Promise<Bytes>;
/** Decrypt AES-CBC with PKCS#7 padding; callers must authenticate ciphertext separately. */
export declare function aesCbcDecrypt(key: Bytes, iv: Bytes, ciphertext: Bytes): Promise<Bytes>;
/** Stateful ChaCha20 stream interface for KeePass protected values. */
export declare class ChaCha20StreamCipher {
    private offset;
    private disposed;
    private readonly key;
    private readonly nonce;
    /** Create a protected-value stream with a 32-byte key and 12-byte nonce. */
    constructor(key: Bytes, nonce: Bytes);
    /** XOR the next keystream bytes into `data`; mutates the supplied buffer. */
    transform(data: Bytes): void;
    /** Wipe the owned key and nonce. */
    dispose(): void;
}
/** Stateful Salsa20 stream interface for KeePass protected values. */
export declare class Salsa20StreamCipher {
    private offset;
    private disposed;
    private readonly key;
    private readonly nonce;
    /** Create a protected-value stream with a 16/32-byte key and 8-byte nonce. */
    constructor(key: Bytes, nonce: Bytes);
    /** XOR the next keystream bytes into `data`; mutates the supplied buffer. */
    transform(data: Bytes): void;
    /** Wipe the owned key and nonce. */
    dispose(): void;
}
