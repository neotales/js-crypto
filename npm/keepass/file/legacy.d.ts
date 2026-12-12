import type { Database } from "../database.ts";
import { type LegacyDocumentLimits, type LegacySaveSettings } from "../legacy/document.ts";
/** The explicit format opt-in required for legacy database operations. */
export interface LegacyKdbx3OptIn {
    readonly allowLegacyKdbx3: true;
}
export interface LegacyDatabaseReadOptions extends LegacyKdbx3OptIn {
    /** Per-limit overrides; unspecified limits use `DEFAULT_LIMITS` (64 MiB input/decompressed/XML/binaries, 1 MiB header). */
    readonly limits?: Partial<LegacyDocumentLimits>;
    /** Cooperative cancellation; active WebCrypto operations cannot be interrupted. */
    readonly signal?: AbortSignal;
}
export interface LegacyDatabaseWriteOptions extends LegacyKdbx3OptIn {
    /** Previously returned settings; individual options below override corresponding settings. */
    readonly settings?: LegacySaveSettings;
    /** Required unless supplied through settings; supported range is bounded by limits (default max 10,000,000). */
    readonly transformRounds?: number;
    /** Overrides settings, otherwise settings or default 0 (no compression). */
    readonly compression?: 0 | 1;
    /** Overrides settings, otherwise settings or default stream id 2. */
    readonly innerStreamId?: 2 | 3;
    /** Overrides settings, otherwise settings or default 1024 bytes. */
    readonly blockBytes?: number;
    /** Per-limit overrides; unspecified limits use the documented defaults. */
    readonly limits?: Partial<LegacyDocumentLimits>;
    /** Cooperative cancellation between stages and within cancellable document/WebCrypto operations. */
    readonly signal?: AbortSignal;
}
/**
 * Opens a KDBX3.0/3.1 document into the mutable model.
 *
 * The caller supplies a 32-byte composite key and must opt into legacy format
 * handling. Unknown header/XML state is rejected. The returned model contains
 * no stream key; temporary inner-stream material is wiped on exit. The caller
 * owns and must dispose the returned database. Caller input/key are not modified.
 * This format uses legacy CBC and checksums, not authenticated encryption;
 * successful parsing does not prove integrity. Errors are thrown (stable
 * `KeePassError.kind` for normalized codec failures). Cancellation is cooperative:
 * cancellable document/WebCrypto work receives the signal; synchronous XML/model
 * conversion observes it at stage boundaries.
 */
export declare function readLegacyDatabase(input: Uint8Array, compositeKey: Uint8Array, options: LegacyDatabaseReadOptions): Promise<{
    database: Database;
    settings: LegacySaveSettings;
}>;
/**
 * Writes a KDBX3.1 database using a fresh inner stream and fresh encryption
 * seeds. Requires the explicit legacy opt-in and a caller-selected AES-KDF
 * cost. No inner-stream key is returned or accepted from the caller. Option
 * precedence is individual `transformRounds`, `compression`, `innerStreamId`,
 * and `blockBytes`, then matching `settings`, then documented defaults for all
 * but required rounds. Concurrent model mutation during serialization is unsupported.
 */
export declare function writeLegacyDatabase(database: Database, compositeKey: Uint8Array, options: LegacyDatabaseWriteOptions): Promise<Uint8Array>;
