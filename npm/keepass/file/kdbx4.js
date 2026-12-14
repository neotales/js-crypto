import { semanticToDatabase, wipeSemanticDatabase, } from "../xml/model_codec.js";
import { resolveLimits } from "../limits.js";
import { resourceLimit } from "../errors.js";
import { importXml } from "../xml.js";
import { writeEncryptedDatabaseXml } from "../xml/encrypted_writer.js";
import { createInnerStreamContext, disposeInnerStreamContext, openKdbx4, sealKdbx4, withInnerStream, } from "../transport/mod.js";
import { cancelled, invalidArgument } from "../errors.js";
const RECOMMENDED_SAVE_SETTINGS = {
    version: 1,
    formatVersion: "4.1",
    kdf: { kind: "aes-kdf", rounds: 600_000 },
    cipher: "aes-256-cbc",
    compression: "none",
    streamId: 2,
};
function check(signal) {
    if (signal?.aborted)
        throw cancelled();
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
export async function openDatabase(bytes, compositeKey, options = {}) {
    if (!(compositeKey instanceof Uint8Array) || compositeKey.length !== 32) {
        throw invalidArgument("KDBX composite key must contain 32 bytes");
    }
    check(options.signal);
    const limits = resolveLimits(options.limits);
    if (options.profile === "trusted") {
        // Caller-vetted input: permit larger Argon2 jobs (256 MiB memory ceiling
        // and a total-work ceiling covering the full raised memory/iteration
        // product). The transport still enforces every ceiling before the KDF.
        limits.maxArgon2MemoryKiB = Math.max(limits.maxArgon2MemoryKiB, 262_144);
        limits.maxArgon2WorkKibPasses = Math.max(limits.maxArgon2WorkKibPasses, limits.maxArgon2MemoryKiB * limits.maxArgon2Iterations);
    }
    const opened = await openKdbx4(bytes, {
        compositeKey,
        maxBytes: options.maxBytes,
        maxKdfRounds: options.maxKdfRounds,
        limits,
        signal: options.signal,
    });
    try {
        check(options.signal);
        const semantic = await withInnerStream(opened.innerStreamContext, (stream) => importXml(opened.xml, {
            innerStream: stream,
            legacyBinaryReferences: false,
            innerBinaries: opened.binaries,
            signal: options.signal,
            limits,
        }));
        check(options.signal);
        // Wipe the semantic document in `finally`: conversion failures must not
        // leave decrypted field/binary buffers in the heap either.
        try {
            const database = semanticToDatabase(semantic);
            try {
                // Backstop only: maxEntries is enforced incrementally during XML
                // parsing (see xml/tree_codec.ts), before the model exists.
                const entryCount = countEntries(database.root);
                if (entryCount > limits.maxEntries) {
                    throw resourceLimit("KDBX entry count exceeds the configured limit", {
                        limit: "maxEntries",
                        requested: entryCount,
                        maximum: limits.maxEntries,
                    });
                }
                check(options.signal);
                return { database, settings: opened.settings };
            }
            catch (error) {
                database.dispose();
                throw error;
            }
        }
        finally {
            wipeSemanticDatabase(semantic);
        }
    }
    finally {
        disposeInnerStreamContext(opened.innerStreamContext);
        opened.xml.fill(0);
        for (const binary of opened.binaries)
            binary.data.fill(0);
    }
}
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
export async function saveDatabase(database, compositeKey, profile, options = {}) {
    // Third argument may be legacy raw settings, a KeePassSaveOptions object,
    // or omitted (recommended defaults).
    let resolvedProfile;
    let resolvedSignal = options.signal;
    if (profile === undefined) {
        resolvedProfile = {
            ...RECOMMENDED_SAVE_SETTINGS,
            kdf: { ...RECOMMENDED_SAVE_SETTINGS.kdf },
        };
    }
    else if (profile === null || typeof profile !== "object" || "version" in profile ||
        "kdf" in profile) {
        resolvedProfile = profile;
    }
    else {
        const saveOptions = profile;
        resolvedSignal = saveOptions.signal ?? resolvedSignal;
        if (saveOptions.settings !== undefined) {
            resolvedProfile = saveOptions.settings;
        }
        else if (saveOptions.preset === "preserve") {
            throw invalidArgument('preset "preserve" requires settings from openDatabase');
        }
        else {
            resolvedProfile = {
                ...RECOMMENDED_SAVE_SETTINGS,
                kdf: { ...RECOMMENDED_SAVE_SETTINGS.kdf },
                ...(saveOptions.preset === "compatible"
                    ? { formatVersion: "4.0" }
                    : {}),
            };
        }
        options = { ...options, signal: resolvedSignal };
    }
    profile = resolvedProfile;
    check(options.signal);
    if (!(compositeKey instanceof Uint8Array) || compositeKey.length !== 32) {
        throw invalidArgument("KDBX composite key must contain 32 bytes");
    }
    validateSettings(profile);
    const keySnapshot = Uint8Array.from(compositeKey);
    const settingsSnapshot = {
        ...profile,
        kdf: { ...profile.kdf },
    };
    let context;
    let xml;
    const binaries = [];
    try {
        context = createInnerStreamContext(settingsSnapshot.streamId);
        for (const record of database.binaryPool.records) {
            const data = record.revealBytes();
            binaries.push({ data, protected: record.protectedValue });
        }
        xml = await withInnerStream(context, (stream) => writeEncryptedDatabaseXml(database, stream, "inner-header"));
        check(options.signal);
        const output = await sealKdbx4(xml, {
            compositeKey: keySnapshot,
            kdf: settingsSnapshot.kdf,
            cipher: settingsSnapshot.cipher,
            compression: settingsSnapshot.compression,
            version: settingsSnapshot.formatVersion,
            innerStreamContext: context,
            binaries,
            signal: options.signal,
        });
        try {
            check(options.signal);
            return output;
        }
        catch (error) {
            output.fill(0);
            throw error;
        }
    }
    finally {
        if (context !== undefined)
            disposeInnerStreamContext(context);
        keySnapshot.fill(0);
        xml?.fill(0);
        for (const binary of binaries)
            binary.data.fill(0);
    }
}
function validateSettings(profile) {
    if (profile === null || typeof profile !== "object" ||
        profile.version !== 1 ||
        (profile.formatVersion !== "4.0" && profile.formatVersion !== "4.1") ||
        (profile.cipher !== "aes-256-cbc" && profile.cipher !== "chacha20") ||
        (profile.compression !== "none" && profile.compression !== "gzip") ||
        (profile.streamId !== 2 && profile.streamId !== 3) ||
        profile.kdf === null || typeof profile.kdf !== "object")
        throw invalidArgument("Invalid KDBX save settings");
    const kdf = profile.kdf;
    if (kdf.kind === "aes-kdf") {
        if (!Number.isSafeInteger(kdf.rounds) || kdf.rounds < 1 ||
            kdf.rounds > 10_000_000) {
            throw invalidArgument("Invalid KDBX save settings");
        }
    }
    else if (kdf.kind === "argon2d" || kdf.kind === "argon2id") {
        if (!Number.isSafeInteger(kdf.memoryKiB) ||
            kdf.memoryKiB < 8 * kdf.parallelism ||
            kdf.memoryKiB > 65_536 || !Number.isSafeInteger(kdf.iterations) ||
            kdf.iterations < 1 || kdf.iterations > 100 ||
            !Number.isSafeInteger(kdf.parallelism) || kdf.parallelism < 1 ||
            kdf.parallelism > 16 || kdf.memoryKiB * kdf.iterations > 16_777_216)
            throw invalidArgument("Invalid KDBX save settings");
    }
    else
        throw invalidArgument("Invalid KDBX save settings");
}
function countEntries(root) {
    let count = 0;
    const stack = [root];
    const seen = new Set();
    while (stack.length > 0) {
        const group = stack.pop();
        if (seen.has(group))
            continue;
        seen.add(group);
        count += group.entries.length;
        for (const history of group.entries) {
            for (const h of history.history)
                count += 1;
        }
        for (const child of group.groups)
            stack.push(child);
    }
    return count;
}
