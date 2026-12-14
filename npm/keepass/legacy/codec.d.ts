/** Bounded KDBX 3.0/3.1 framing helpers. This module performs no cryptography
 * other than SHA-256 checksums required by the legacy hashed-block container.
 * Hashed-block framing is adapted from the MIT-licensed Neotales
 * `jsr/keepass/hashed_blocks.ts` implementation;
 * Rust wire conventions are cross-checked against `rs-keepass`'s `wire.rs`. */
export interface LegacyLimits {
    /** Maximum input size in bytes. */
    readonly maxInputBytes: number;
    /** Maximum header size in bytes. */
    readonly maxHeaderBytes: number;
    /** Maximum number of payload blocks. */
    readonly maxBlocks: number;
    /** Maximum size of one block in bytes. */
    readonly maxBlockBytes: number;
    /** Maximum combined payload size in bytes. */
    readonly maxPayloadBytes: number;
}
export declare const DEFAULT_LEGACY_LIMITS: LegacyLimits;
export type LegacyErrorCode = "MALFORMED" | "TRUNCATED" | "UNSUPPORTED" | "LIMIT" | "CHECKSUM" | "CANCELLED";
/** A bounded legacy-frame error. Messages never include input bytes. */
export declare class LegacyCodecError extends Error {
    readonly code: LegacyErrorCode;
    constructor(code: LegacyErrorCode, message: string);
}
export interface Kdbx3Header {
    readonly version: "3.0" | "3.1";
    readonly cipher: Uint8Array;
    readonly compression: 0 | 1;
    readonly masterSeed: Uint8Array;
    readonly transformSeed: Uint8Array;
    readonly transformRounds: bigint;
    readonly iv: Uint8Array;
    readonly innerStreamKey: Uint8Array;
    readonly streamStartBytes: Uint8Array;
    readonly innerStreamId: number;
    /** Unknown fields retained for lossless read/modify/write integrations. */
    readonly unknownFields: readonly {
        readonly id: number;
        readonly value: Uint8Array;
    }[];
    readonly bytesRead: number;
}
/** Parses KDBX3 public header fields, including required inner-stream framing.
 * It does not derive keys, authenticate, decrypt, or validate a database.
 *
 * @param data KDBX3 file bytes.
 * @param options Resource-limit overrides.
 * @returns Parsed header fields and bytes consumed.
 * @throws {LegacyCodecError} For invalid, truncated, unsupported or oversized headers.
 * @example
 * ```ts
 * import { readLegacyDatabase } from "@neotales/keepass";
 * const opened = await readLegacyDatabase(fileBytes, compositeKey, { allowLegacyKdbx3: true });
 * opened.database.dispose();
 * ```
 */
export declare function readKdbx3Header(data: Uint8Array, options?: Partial<LegacyLimits>): Kdbx3Header;
/** Writes KDBX3 header field framing. All required fields and lengths are checked.
 *
 * @param header Header fields to encode.
 * @param options Resource-limit overrides.
 * @returns Encoded header bytes.
 * @throws {LegacyCodecError} For invalid fields or exceeded limits.
 * @example
 * ```ts
 * import { writeLegacyDatabase } from "@neotales/keepass";
 * const bytes = await writeLegacyDatabase(database, compositeKey, { allowLegacyKdbx3: true, transformRounds: 600000 });
 * ```
 */
export declare function writeKdbx3Header(header: Omit<Kdbx3Header, "bytesRead" | "unknownFields"> & {
    readonly unknownFields?: readonly {
        readonly id: number;
        readonly value: Uint8Array;
    }[];
}, options?: Partial<LegacyLimits>): Uint8Array;
/** Verifies a decrypted inner stream's 32-byte start marker, then returns the
 * remaining bytes as a copy. Marker mismatch is only framing failure, not an
 * authenticated password result.
 *
 * @param data Decrypted stream including its marker.
 * @param marker Expected 32-byte marker.
 * @returns A copy of the remaining stream bytes.
 * @throws {LegacyCodecError} For invalid, truncated or mismatched markers.
 * @example
 * ```ts
 * import { readLegacyDatabase } from "@neotales/keepass";
 * const opened = await readLegacyDatabase(fileBytes, compositeKey, { allowLegacyKdbx3: true });
 * opened.database.dispose();
 * ```
 */
export declare function readStreamStart(data: Uint8Array, marker: Uint8Array): Uint8Array;
/** Reads legacy SHA-256 hashed blocks and checks the indexed zero terminator.
 * A successful return validates framing/checksums only, not file authenticity.
 *
 * @param data Encoded blocks.
 * @param options Resource-limit overrides.
 * @param signal Cooperative cancellation signal.
 * @returns Concatenated payload bytes.
 * @throws {LegacyCodecError} For malformed, truncated, oversized or mismatched blocks, or cancellation.
 * @example
 * ```ts
 * import { readLegacyDatabase } from "@neotales/keepass";
 * const opened = await readLegacyDatabase(fileBytes, compositeKey, { allowLegacyKdbx3: true });
 * opened.database.dispose();
 * ```
 */
export declare function readHashedBlocks(data: Uint8Array, options?: Partial<LegacyLimits>, signal?: AbortSignal): Promise<Uint8Array>;
/** Writes indexed SHA-256 blocks and a zero-hash, zero-length terminator.
 *
 * @param data Payload bytes.
 * @param blockSize Maximum block size in bytes.
 * @param options Resource-limit overrides.
 * @param signal Cooperative cancellation signal.
 * @returns Encoded hashed blocks.
 * @throws {LegacyCodecError} For invalid size, exceeded limits or cancellation.
 * @example
 * ```ts
 * import { writeLegacyDatabase } from "@neotales/keepass";
 * const bytes = await writeLegacyDatabase(database, compositeKey, { allowLegacyKdbx3: true, transformRounds: 600000 });
 * ```
 */
export declare function writeHashedBlocks(data: Uint8Array, blockSize: number, options?: Partial<LegacyLimits>, signal?: AbortSignal): Promise<Uint8Array>;
