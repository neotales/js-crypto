import { Database } from "../database.ts";
import { type Kdbx4SaveSettings } from "../transport/mod.ts";
/** Synthetic already-derived key and explicit supported save profile. */
export type Kdbx4Profile = Kdbx4SaveSettings;
/** Bounds and cancellation for in-memory database operations. */
export interface Kdbx4Options {
    signal?: AbortSignal;
    maxBytes?: number;
    maxKdfRounds?: number;
}
/**
 * Authenticates and opens a bounded in-memory KDBX4 document into the mutable model.
 * `compositeKey` is already-derived 32-byte material; this API does not handle passwords.
 * The returned database is caller-owned and must be disposed. Cancellation is checked
 * alongside the database. Crypto is cooperatively cancellable: KDF and sealing
 * operations cannot be interrupted, but cancellation is checked after each await.
 */
export declare function openDatabase(bytes: Uint8Array, compositeKey: Uint8Array, options?: Kdbx4Options): Promise<{
    database: Database;
    settings: Kdbx4SaveSettings;
}>;
/**
 * Serializes and seals a model using settings returned by {@link openDatabase}.
 * A fresh protected-value stream key and stream are created per save. The database is not
 * mutated; failures throw and produce no returned partial document.
 */
export declare function saveDatabase(database: Database, compositeKey: Uint8Array, profile: Kdbx4SaveSettings, options?: Pick<Kdbx4Options, "signal">): Promise<Uint8Array>;
