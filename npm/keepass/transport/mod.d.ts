import { type InnerBinary } from "../framing/mod.ts";
import { type KeePassLimits } from "../limits.ts";
import { type InnerRandomStream } from "../inner_stream.ts";
/** KDBX4 key derivation parameters: AES-KDF rounds or Argon2 cost factors. */
export type Kdbx4KdfParameters = {
    /** AES key derivation algorithm. */
    kind: "aes-kdf";
    /** Number of AES transformation rounds. */
    rounds: number;
} | {
    /** Argon2 variant. */
    kind: "argon2d" | "argon2id";
    /** Memory cost in KiB. */
    memoryKiB: number;
    /** Number of passes over memory. */
    iterations: number;
    /** Number of parallel lanes. */
    parallelism: number;
};
/** Options for sealing an in-memory KDBX4 document. */
export interface SealOptions {
    /** Synthetic composite key material, exactly 32 bytes; no password processing is performed. */
    compositeKey: Uint8Array;
    /** AES-KDF parameters (default 600,000 rounds; max 10,000,000) or Argon2 parameters (max 64 MiB and 16,777,216 KiB-passes). */
    kdf?: Kdbx4KdfParameters;
    /** Outer cipher; defaults to AES-256-CBC. */
    cipher?: "aes-256-cbc" | "chacha20";
    /** Payload compression; defaults to none. */
    compression?: "none" | "gzip";
    /** Format version, defaulting to 4.1. */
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
    /** Non-secret settings extracted from the authenticated document. */
    readonly settings: Kdbx4SaveSettings;
}
/** Versioned non-secret settings suitable for a subsequent KDBX4 save. */
export interface Kdbx4SaveSettings {
    /** Settings schema version. */
    readonly version: 1;
    /** KDBX file format version. */
    readonly formatVersion: "4.0" | "4.1";
    /** Outer encryption cipher. */
    readonly cipher: "aes-256-cbc" | "chacha20";
    /** Payload compression. */
    readonly compression: "none" | "gzip";
    /** Protected-value inner stream identifier. */
    readonly streamId: 2 | 3;
    /** Key derivation parameters, excluding secret key material. */
    readonly kdf: Kdbx4KdfParameters;
}
/** Opaque continuation token; the inner stream key is never exposed. */
export interface InnerStreamContext {
    /** Brand identifying the opaque context. */
    readonly __opaqueInnerStreamContext: unique symbol;
}
/**
 * Runs protected-value work with a context-owned stream and disposes it on return.
 *
 * @param context Live opaque stream context.
 * @param operation Work performed with the stream.
 * @returns The operation's result.
 * @throws {KeePassError} If the context is unknown or disposed.
 * @example
 * ```ts
 * import { InnerRandomStream } from "@neotales/keepass";
 * const useStream = (stream: InnerRandomStream) => stream.dispose();
 * ```
 */
export declare function withInnerStream<T>(context: InnerStreamContext, operation: (stream: InnerRandomStream) => T | Promise<T>): Promise<T>;
/**
 * Creates an opaque fresh-stream context for one encrypted save.
 *
 * @param streamId Protected-value stream algorithm identifier.
 * @returns Context owning a randomly generated key.
 * @throws {KeePassError} If the random source returns an invalid buffer.
 * @throws {TypeError} If the host random source rejects the request.
 * @example
 * ```ts
 * import type { Kdbx4SaveSettings } from "@neotales/keepass";
 * const streamId: Kdbx4SaveSettings["streamId"] = 2;
 * ```
 */
export declare function createInnerStreamContext(streamId: 2 | 3): InnerStreamContext;
/**
 * Disposes key material owned by an opaque stream context.
 *
 * @param context Context to dispose; unknown or disposed contexts are ignored.
 * @example
 * ```ts
 * import { Database } from "@neotales/keepass";
 * new Database().dispose();
 * ```
 */
export declare function disposeInnerStreamContext(context: InnerStreamContext): void;
/**
 * Seals XML bytes as an authenticated KDBX4 in-memory document.
 * XML and inner header together are limited to 64 MiB. Cancellation is
 * cooperative between stages; an active cryptographic primitive may finish.
 *
 * @param xml XML payload bytes.
 * @param options Composite key, settings, attachments and optional abort signal.
 * @returns Authenticated encrypted KDBX bytes.
 * @throws {KeePassError} For invalid arguments, resource limits, unsupported framing, or cancellation.
 * @throws {CryptoError} If a cryptographic primitive fails.
 * @throws {TypeError} If a host cryptographic or compression operation rejects its arguments.
 * @throws {RangeError} If the host cannot allocate a required buffer.
 * @example
 * ```ts
 * import { Database, saveDatabase } from "@neotales/keepass";
 * const bytes = await saveDatabase(new Database(), new Uint8Array(32));
 * ```
 */
export declare function sealKdbx4(xml: Uint8Array, options: SealOptions): Promise<Uint8Array>;
/**
 * Authenticates the header and every payload block before decryption or decompression.
 * Input and key are copied. Cancellation is cooperative between operations and
 * blocks; an active cryptographic primitive may finish before abort is observed.
 *
 * @param input KDBX4 file bytes.
 * @param options Composite key, resource ceilings, and optional abort signal.
 * @returns Decrypted XML, attachments, stream context, and save settings.
 * @throws {KeePassError} For malformed, truncated or unsupported input, resource limits, authentication failure, or cancellation.
 * @throws {CryptoError} If a cryptographic primitive fails.
 * @throws {TypeError} If a host cryptographic or compression operation rejects its arguments.
 * @throws {RangeError} If the host cannot allocate a required buffer.
 * @example
 * ```ts
 * import { openDatabase } from "@neotales/keepass";
 * const open = (bytes: Uint8Array, key: Uint8Array) => openDatabase(bytes, key);
 * ```
 */
export declare function openKdbx4(input: Uint8Array, options: OpenOptions): Promise<OpenResult>;
