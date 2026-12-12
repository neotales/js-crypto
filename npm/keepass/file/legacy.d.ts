import type { Database } from "../database.ts";
import { type LegacyDocumentLimits, type LegacySaveSettings } from "../legacy/document.ts";
/** The explicit format opt-in required for legacy database operations. */
export interface LegacyKdbx3OptIn {
    readonly allowLegacyKdbx3: true;
}
export interface LegacyDatabaseReadOptions extends LegacyKdbx3OptIn {
    readonly limits?: Partial<LegacyDocumentLimits>;
    readonly signal?: AbortSignal;
}
export interface LegacyDatabaseWriteOptions extends LegacyKdbx3OptIn {
    readonly settings?: LegacySaveSettings;
    /** AES-KDF rounds are required; select a cost appropriate to the caller. */
    readonly transformRounds?: number;
    readonly compression?: 0 | 1;
    readonly innerStreamId?: 2 | 3;
    readonly blockBytes?: number;
    readonly limits?: Partial<LegacyDocumentLimits>;
    readonly signal?: AbortSignal;
}
/**
 * Opens a KDBX3.0/3.1 document into the mutable model.
 *
 * The caller supplies a 32-byte composite key and must opt into legacy format
 * handling. Unknown header/XML state is rejected. The returned model contains
 * no stream key; temporary inner-stream material is wiped on exit. This format
 * uses legacy CBC and checksums, not authenticated encryption.
 */
export declare function readLegacyDatabase(input: Uint8Array, compositeKey: Uint8Array, options: LegacyDatabaseReadOptions): Promise<{
    database: Database;
    settings: LegacySaveSettings;
}>;
/**
 * Writes a KDBX3.1 database using a fresh inner stream and fresh encryption
 * seeds. Requires the explicit legacy opt-in and a caller-selected AES-KDF
 * cost. No inner-stream key is returned or accepted from the caller.
 */
export declare function writeLegacyDatabase(database: Database, compositeKey: Uint8Array, options: LegacyDatabaseWriteOptions): Promise<Uint8Array>;
