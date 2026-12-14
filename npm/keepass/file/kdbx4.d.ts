import { Database } from "../database.ts";
import { type KeePassLimits } from "../limits.ts";
import { type Kdbx4SaveSettings } from "../transport/mod.ts";
/** Synthetic already-derived key and explicit supported save profile. */
export type Kdbx4Profile = Kdbx4SaveSettings;
/**
 * Bounds and cancellation for in-memory KDBX4 operations.
 *
 * `maxBytes` defaults to 64 MiB for authenticated/decompressed payloads;
 * `maxKdfRounds` defaults to 10,000,000 AES-KDF rounds. Both are upper limits
 * on work/data accepted, not target costs. Inputs and the composite key are
 * snapshotted by the transport before processing; caller-owned bytes are not
 * wiped or modified.
 */
export interface Kdbx4Options {
    /** Cooperative cancellation signal. */
    signal?: AbortSignal;
    /** Maximum authenticated and decompressed payload bytes; defaults to 64 MiB. */
    maxBytes?: number;
    /** Maximum AES-KDF rounds; defaults to 10,000,000. */
    maxKdfRounds?: number;
    /**
     * Resource limits enforced during open (merged over `DEFAULT_LIMITS` via
     * `resolveLimits`). The resolved limits are passed to the transport and
     * enforced BEFORE the KDF runs (input/header/decompressed sizes, AES-KDF
     * rounds, and Argon2 memory/iterations/lanes/total-work ceilings), and
     * `maxEntries` is enforced incrementally during XML parsing.
     */
    limits?: Partial<KeePassLimits>;
    /** `"trusted"` raises the Argon2 ceilings (memory and total work) for caller-vetted input; `"standard"` uses the resolved/default limits unchanged. */
    profile?: "standard" | "trusted";
}
/**
 * Options for {@link saveDatabase}; `settings` preserves an opened settings object.
 * `preset: "recommended"` (and omitting `settings` entirely) uses AES-KDF at
 * 600,000 rounds — never a weaker default. Weaker/fast KDF parameters are
 * only ever used when a caller passes explicit `settings` (e.g. tests or
 * benchmarks), which is the supported way to opt into synthetic costs.
 */
export interface KeePassSaveOptions {
    /** Save preset; preserve requires settings. */
    preset?: "recommended" | "compatible" | "preserve";
    /** Explicit settings, taking precedence over the preset. */
    settings?: Kdbx4SaveSettings;
    /** Cooperative cancellation signal. */
    signal?: AbortSignal;
}
/**
 * Authenticates and opens a bounded in-memory KDBX4 document into the mutable model.
 * Supports KDBX4.0/4.1 and the AES-KDF, Argon2d and Argon2id profiles accepted by
 * the transport. `compositeKey` is already-derived 32-byte material; passwords
 * are not handled. Caller input and key are snapshotted; neither is modified.
 * The returned database is caller-owned and must be disposed. Failures throw
 * `KeePassError` with stable `kind` values for expected failures (truncated,
 * malformed, unsupported, resource_limit, authentication, cancelled or runtime).
 * Unexpected non-library exceptions from the host runtime propagate unchanged.
 * Cancellation is checked during XML parsing
 * and between transport KDF, cipher, compression, header authentication and
 * payload-block operations. An active crypto primitive cannot be interrupted;
 * abort is observed when it completes.
 *
 * @param bytes KDBX4 file bytes.
 * @param compositeKey Already-derived 32-byte composite key.
 * @param options Limits and cooperative cancellation.
 * @returns The owned database and reusable save settings.
 * @throws {KeePassError} For invalid arguments, malformed or unsupported input, limits, authentication, cancellation or runtime failures.
 * @example
 * ```ts
 * import { openDatabase } from "@neotales/keepass";
 * declare const fileBytes: Uint8Array, compositeKey: Uint8Array;
 * const opened = await openDatabase(fileBytes, compositeKey);
 * opened.database.dispose();
 * ```
 */
export declare function openDatabase(bytes: Uint8Array, compositeKey: Uint8Array, options?: Kdbx4Options): Promise<{
    database: Database;
    settings: Kdbx4SaveSettings;
}>;
/**
 * Serializes and seals a model using settings returned by {@link openDatabase}.
 * When neither settings nor a preset are supplied, the recommended default
 * (AES-KDF at 600,000 rounds) is used; fast synthetic KDF costs must be
 * requested explicitly through `settings`/`profile`.
 * A fresh protected-value stream key and stream are created per save. The database is not
 * mutated, but callers must not mutate it concurrently with a save. The key and
 * settings are snapshotted. Expected failures throw `KeePassError` with a
 * stable `kind`; unexpected non-library host exceptions propagate unchanged.
 * no partial output is returned. Cancellation is checked between serialization
 * and transport stages and between payload blocks. An active crypto primitive
 * cannot be interrupted.
 *
 * @param database Mutable database to serialize.
 * @param compositeKey Already-derived 32-byte composite key.
 * @param profile Explicit settings or save options; defaults to recommended settings.
 * @param options Optional cancellation signal.
 * @returns Encrypted KDBX4 bytes.
 * @throws {KeePassError} For invalid settings or key, limits, cancellation or runtime failures.
 * @example
 * ```ts
 * import { saveDatabase, type Database } from "@neotales/keepass";
 * declare const database: Database, compositeKey: Uint8Array;
 * const bytes = await saveDatabase(database, compositeKey);
 * ```
 */
export declare function saveDatabase(database: Database, compositeKey: Uint8Array, profile?: Kdbx4SaveSettings | KeePassSaveOptions, options?: Pick<Kdbx4Options, "signal">): Promise<Uint8Array>;
