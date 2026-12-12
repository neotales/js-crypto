/** Bounded KDBX4 framing primitives; no key derivation or cipher implementation. */
import { type Kdbx4Header } from "../mod.ts";
export type FramingErrorCode = "MALFORMED" | "TRUNCATED" | "LIMIT" | "AUTHENTICATION" | "UNSUPPORTED" | "RUNTIME" | "CANCELLED";
export declare class FramingError extends Error {
    readonly code: FramingErrorCode;
    constructor(code: FramingErrorCode, message: string, options?: {
        cause?: unknown;
    });
}
export interface Limits {
    /** Called between authenticated block operations for cooperative cancellation. */
    checkpoint?: () => void;
    maxBytes?: number;
    maxBlocks?: number;
    /** Maximum size of each authenticated payload block. */
    maxBlockBytes?: number;
    /** Writer chunk size; must not exceed `maxBlockBytes`. */
    blockSize?: number;
}
/** Parse a serialized KDBX4 header; the existing bounded header parser validates field/KDF metadata. */
export declare function parseOuterHeader(bytes: Uint8Array): Kdbx4Header;
export interface OuterHeaderFields {
    readonly header: Kdbx4Header;
    readonly masterSeed: Uint8Array;
    readonly encryptionIv: Uint8Array;
    readonly kdfDictionary: Uint8Array;
    readonly rawHeader: Uint8Array;
    /** Unknown and obsolete fields are retained byte-for-byte; callers must not drop these when saving. */
    readonly preservedFields: readonly {
        readonly id: number;
        readonly value: Uint8Array;
    }[];
    /** Offset immediately after the outer-header terminator in a larger KDBX file buffer. */
    readonly bytesRead: number;
}
/**
 * Extract authenticated-header inputs from a complete or partial KDBX4 buffer.
 * Returns independent copies, rejects duplicate IDs, and preserves unknown or obsolete
 * fields byte-for-byte. `bytesRead` points just after the outer header, before KDBX4
 * header hash/HMAC and payload. Inputs are capped at the 1 MiB header limit.
 */
export declare function extractOuterHeaderFields(fileBytes: Uint8Array): OuterHeaderFields;
/**
 * Serialize required KDBX4 fields and optionally retained unknown fields.
 * Omitting `preservedFields` is an explicit choice to discard unknown/obsolete metadata.
 * `kdfDictionary` is already encoded VariantDictionary data; total header size is capped at 1 MiB.
 */
export declare function serializeOuterHeader(input: {
    version: "4.0" | "4.1";
    cipher: "aes-256-cbc" | "chacha20";
    compression: "none" | "gzip";
    masterSeed: Uint8Array;
    encryptionIv: Uint8Array;
    kdfDictionary: Uint8Array;
    /** Preserved unknown/obsolete fields from extraction; omitting them explicitly accepts loss. */
    preservedFields?: readonly {
        readonly id: number;
        readonly value: Uint8Array;
    }[];
}): Uint8Array;
/** Add the KDBX4 header SHA-256 and keyed HMAC. Key is 64-byte derived HMAC base material. */
export declare function authenticateHeader(header: Uint8Array, hmacBaseKey: Uint8Array): Promise<Uint8Array>;
/** Verify both KDBX4 header authenticators before parsing and returning the header. */
export declare function verifyAuthenticatedHeader(framed: Uint8Array, hmacBaseKey: Uint8Array): Promise<{
    header: Kdbx4Header;
    bytes: Uint8Array;
}>;
/** Serialize sequential indexed KDBX HMAC blocks, including a tagged empty end block. */
export declare function writeHmacBlocks(data: Uint8Array, base: Uint8Array, limits?: Limits): Promise<Uint8Array>;
/** Verify every tag/length and required terminal block before yielding payload bytes. */
export declare function readHmacBlocks(data: Uint8Array, base: Uint8Array, limits?: Limits): Promise<Uint8Array>;
export interface InnerBinary {
    readonly data: Uint8Array;
    readonly protected: boolean;
}
/** Serialize KDBX inner stream metadata and attachment records using the same field and aggregate bounds as the parser. */
export declare function serializeInnerHeader(streamId: 2 | 3, streamKey: Uint8Array, binaries?: readonly InnerBinary[], maximum?: number, maxRecords?: number, maxFieldBytes?: number): Uint8Array;
/** Parse inner header and attachments, allowing record ordering but requiring stream metadata by the terminator. */
export declare function parseInnerHeader(data: Uint8Array, maximum?: number, maxRecords?: number, maxFieldBytes?: number): {
    streamId: 2 | 3;
    streamKey: Uint8Array;
    binaries: InnerBinary[];
    bytesRead: number;
};
/** Compress using platform gzip streams; none returns an independent copy. */
export declare function compressPayload(data: Uint8Array, compression: "none" | "gzip", maximum?: number, signal?: AbortSignal): Promise<Uint8Array>;
/** Decompress gzip with an output ceiling; none validates and copies input. */
export declare function decompressPayload(data: Uint8Array, compression: "none" | "gzip", maximum?: number, maxInput?: number, signal?: AbortSignal): Promise<Uint8Array>;
