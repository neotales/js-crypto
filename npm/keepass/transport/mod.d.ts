import { type InnerBinary } from "../framing/mod.ts";
import { type KeePassLimits } from "../limits.ts";
import { type InnerRandomStream } from "../inner_stream.ts";
export interface SealOptions {
    /** Synthetic composite key material, exactly 32 bytes; no password processing is performed. */
    compositeKey: Uint8Array;
    /** AES-KDF parameters (default 600,000 rounds; max 10,000,000) or Argon2 parameters (max 64 MiB and 16,777,216 KiB-passes). */
    kdf?: {
        kind: "aes-kdf";
        rounds: number;
    } | {
        kind: "argon2d" | "argon2id";
        memoryKiB: number;
        iterations: number;
        parallelism: number;
    };
    /** Outer cipher; defaults to AES-256-CBC. */
    cipher?: "aes-256-cbc" | "chacha20";
    /** Payload compression; defaults to none. */
    compression?: "none" | "gzip";
    version?: "4.0" | "4.1";
    /** Opaque token from `openKdbx4`, only for rewrapping unchanged protected XML bytes. */
    innerStreamContext?: InnerStreamContext;
    /** Synthetic attachment records included in the inner header. */
    binaries?: readonly InnerBinary[];
    /** Cooperative cancellation between operations; an active primitive may finish. */
    signal?: AbortSignal;
}
/** Controls the in-memory read boundary; never obtains key material itself. */
export interface OpenOptions {
    /** Synthetic composite key material, exactly 32 bytes. */
    compositeKey: Uint8Array;
    /** Maximum authenticated/decompressed payload size; defaults to 64 MiB. */
    maxBytes?: number;
    /** Maximum AES-KDF rounds; defaults to 10,000,000. */
    maxKdfRounds?: number;
    /**
     * Resolved resource limits (see `resolveLimits`). When supplied, the
     * transport enforces `maxInputBytes`, `maxHeaderBytes`,
     * `maxDecompressedBytes`, `maxAesKdfRounds`, and the Argon2 ceilings
     * (`maxArgon2MemoryKiB`, `maxArgon2Iterations`, `maxArgon2Lanes`,
     * `maxArgon2WorkKibPasses`) against the header's KDF parameters BEFORE
     * running the KDF. Explicit `maxBytes`/`maxKdfRounds` values can only
     * tighten these bounds, never loosen them.
     */
    limits?: KeePassLimits;
    /** Cooperative cancellation between operations; an active primitive may finish. */
    signal?: AbortSignal;
}
/** Authenticated document bytes and parsed inner-stream metadata. */
export interface OpenResult {
    /** XML bytes after authenticated decryption and bounded decompression. */
    xml: Uint8Array;
    /** Attachment records from the inner header. */
    binaries: InnerBinary[];
    /** Opaque context for resealing unchanged XML with protected-value bytes intact. */
    innerStreamContext: InnerStreamContext;
    readonly settings: Kdbx4SaveSettings;
}
/** Versioned non-secret settings suitable for a subsequent KDBX4 save. */
export interface Kdbx4SaveSettings {
    readonly version: 1;
    readonly formatVersion: "4.0" | "4.1";
    readonly cipher: "aes-256-cbc" | "chacha20";
    readonly compression: "none" | "gzip";
    readonly streamId: 2 | 3;
    readonly kdf: NonNullable<SealOptions["kdf"]>;
}
/** Opaque continuation token; the inner stream key is never exposed. */
export interface InnerStreamContext {
    readonly __opaqueInnerStreamContext: unique symbol;
}
/** Runs protected-value work with a context-owned stream and disposes it on return. */
export declare function withInnerStream<T>(context: InnerStreamContext, operation: (stream: InnerRandomStream) => T | Promise<T>): Promise<T>;
/** Creates an opaque fresh-stream context for one encrypted save. */
export declare function createInnerStreamContext(streamId: 2 | 3): InnerStreamContext;
/** Disposes key material owned by an opaque stream context. */
export declare function disposeInnerStreamContext(context: InnerStreamContext): void;
/** Seal synthetic XML bytes as an authenticated KDBX4 in-memory document. */
export declare function sealKdbx4(xml: Uint8Array, options: SealOptions): Promise<Uint8Array>;
/** Authenticate header and every payload block before decrypting or decompressing. */
export declare function openKdbx4(input: Uint8Array, options: OpenOptions): Promise<OpenResult>;
