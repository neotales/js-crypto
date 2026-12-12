import { type LegacyLimits } from "./codec.ts";
export interface LegacyDocumentLimits extends LegacyLimits {
    readonly maxAesKdfRounds: number;
    readonly maxGzipBytes: number;
}
export declare const DEFAULT_LEGACY_DOCUMENT_LIMITS: Readonly<LegacyDocumentLimits>;
export interface LegacyDocument {
    readonly version: "3.0" | "3.1";
    /** XML bytes after decompression; returned as an owned copy. */
    readonly xml: Uint8Array;
    /** Integration context. `key` is key material, not a reusable save setting;
     * every byte array is a caller-owned copy. */
    readonly innerStream: {
        readonly id: number;
        readonly key: Uint8Array;
        readonly startBytes: Uint8Array;
    };
    readonly unknownHeaderFields: readonly {
        readonly id: number;
        readonly value: Uint8Array;
    }[];
    readonly compression: 0 | 1;
    readonly transformRounds: bigint;
    /** Nonsecret settings sufficient for an explicit KDBX 3.1 save.
     * Per-file seeds, IVs and inner stream keys are deliberately excluded. */
    readonly saveSettings: LegacySaveSettings;
}
/** Nonsecret KDBX 3.1 conversion settings. `blockBytes` is the largest
 * observed source block size (or 1 for an empty stream), not guaranteed to be
 * the historical writer's configured block size. */
export interface LegacySaveSettings {
    readonly version: "3.1";
    readonly cipher: "aes-256-cbc";
    readonly compression: 0 | 1;
    readonly transformRounds: number;
    readonly blockBytes: number;
    readonly innerStreamId: number;
}
export interface LegacySaveOptions {
    /** Must be "3.1" when supplied; saving never implicitly writes KDBX 3.0. */
    readonly version?: "3.1";
    /** Only AES-256-CBC is supported by this KDBX3 codec. */
    readonly cipher?: "aes-256-cbc";
    /** A 32-byte KeePass composite key, supplied by the caller. */
    readonly compositeKey: Uint8Array;
    /** Transform seed, master seed and CBC IV are caller-controlled synthetic or application data. */
    readonly masterSeed: Uint8Array;
    readonly transformSeed: Uint8Array;
    readonly transformRounds: number;
    readonly iv: Uint8Array;
    readonly innerStreamKey: Uint8Array;
    readonly streamStartBytes: Uint8Array;
    readonly innerStreamId: number;
    readonly compression: 0 | 1;
    readonly blockBytes: number;
    /** Unknown header fields preserved verbatim when explicitly supplied. */
    readonly unknownHeaderFields?: readonly {
        readonly id: number;
        readonly value: Uint8Array;
    }[];
}
/** Reads KDBX 3.0/3.1 documents using caller-supplied composite bytes.
 * It verifies the stream-start marker, hashed blocks, bounded decompression,
 * and XML `HeaderHash` binding; these format checks do not authenticate the
 * file. Cancellation is cooperative: AES-KDF and crypto digest/decrypt steps
 * cannot be interrupted, so an abort waits for the active step and is checked
 * immediately afterward. Returned byte arrays are caller-owned. Temporary
 * buffer wiping is best-effort in a managed runtime. */
export declare function readLegacyDocument(input: Uint8Array, compositeKey: Uint8Array, overrides?: Partial<LegacyDocumentLimits>, signal?: AbortSignal): Promise<LegacyDocument>;
/** Writes an explicitly KDBX 3.1 AES-KDF/AES-CBC document. No random values
 * are generated and no legacy-vs-modern format selection is implicit. Input
 * XML must contain exactly one `<HeaderHash>` element; its text is replaced
 * with SHA-256 of the emitted header. An optional signal cancels cooperatively:
 * KDF and Web Crypto operations are not interruptible and cancellation waits
 * for the active stage. Temporary-buffer wiping is best-effort in a managed
 * runtime. Legacy CBC/block checksums do not authenticate the resulting file. */
export declare function writeLegacyDocument(xml: Uint8Array, options: LegacySaveOptions, overrides?: Partial<LegacyDocumentLimits>, signal?: AbortSignal): Promise<Uint8Array>;
