import { type LegacyLimits } from "./codec.ts";
/** Resource limits for encrypted legacy documents. */
export interface LegacyDocumentLimits extends LegacyLimits {
    /** Maximum AES-KDF rounds. */
    readonly maxAesKdfRounds: number;
    /** Maximum decompressed gzip payload in bytes. */
    readonly maxGzipBytes: number;
}
/** Default legacy document limits, including one million KDF rounds and 64 MiB gzip output. */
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
    /** Target KDBX version. */
    readonly version: "3.1";
    /** Payload cipher. */
    readonly cipher: "aes-256-cbc";
    /** Compression flag: 0 for none, 1 for gzip. */
    readonly compression: 0 | 1;
    /** AES-KDF round count. */
    readonly transformRounds: number;
    /** Largest observed payload block in bytes. */
    readonly blockBytes: number;
    /** Protected-value inner stream identifier. */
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
 * buffer wiping is best-effort in a managed runtime.
 *
 * @param input KDBX3 file bytes.
 * @param compositeKey Already-derived 32-byte key.
 * @param overrides Resource-limit overrides.
 * @param signal Cooperative cancellation signal.
 * @returns Decrypted document and nonsecret settings.
 * @throws {LegacyCodecError} For malformed, truncated, unsupported or oversized data, checksum failure, or cancellation.
 * @example
 * ```ts
 * import { readLegacyDatabase } from "@neotales/keepass";
 * const opened = await readLegacyDatabase(fileBytes, compositeKey, { allowLegacyKdbx3: true });
 * opened.database.dispose();
 * ```
 */
export declare function readLegacyDocument(input: Uint8Array, compositeKey: Uint8Array, overrides?: Partial<LegacyDocumentLimits>, signal?: AbortSignal): Promise<LegacyDocument>;
/** Writes an explicitly KDBX 3.1 AES-KDF/AES-CBC document. No random values
 * are generated and no legacy-vs-modern format selection is implicit. Input
 * XML must contain exactly one `<HeaderHash>` element; its text is replaced
 * with SHA-256 of the emitted header. An optional signal cancels cooperatively:
 * KDF and Web Crypto operations are not interruptible and cancellation waits
 * for the active stage. Temporary-buffer wiping is best-effort in a managed
 * runtime. Legacy CBC/block checksums do not authenticate the resulting file.
 *
 * @param xml XML bytes with a HeaderHash element.
 * @param options Explicit encryption settings and seeds.
 * @param overrides Resource-limit overrides.
 * @param signal Cooperative cancellation signal.
 * @returns Encoded KDBX3.1 file bytes.
 * @throws {LegacyCodecError} For malformed or unsupported settings, exceeded limits, or cancellation.
 * @example
 * ```ts
 * import { writeLegacyDatabase } from "@neotales/keepass";
 * const bytes = await writeLegacyDatabase(database, compositeKey, { allowLegacyKdbx3: true, transformRounds: 600000 });
 * ```
 */
export declare function writeLegacyDocument(xml: Uint8Array, options: LegacySaveOptions, overrides?: Partial<LegacyDocumentLimits>, signal?: AbortSignal): Promise<Uint8Array>;
