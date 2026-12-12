import { semanticToDatabase } from "../xml/model_codec.js";
import { importXml } from "../xml.js";
import { writeEncryptedDatabaseXml } from "../xml/encrypted_writer.js";
import { openKdbx4, sealKdbx4, createInnerStreamContext, disposeInnerStreamContext, withInnerStream, } from "../transport/mod.js";
import { cancelled, invalidArgument } from "../errors.js";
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
 */
export async function openDatabase(bytes, compositeKey, options = {}) {
    if (!(compositeKey instanceof Uint8Array) || compositeKey.length !== 32) {
        throw invalidArgument("KDBX composite key must contain 32 bytes");
    }
    check(options.signal);
    const opened = await openKdbx4(bytes, {
        compositeKey,
        maxBytes: options.maxBytes,
        maxKdfRounds: options.maxKdfRounds,
        signal: options.signal,
    });
    try {
        check(options.signal);
        const semantic = await withInnerStream(opened.innerStreamContext, (stream) => importXml(opened.xml, {
            innerStream: stream,
            legacyBinaryReferences: false,
            innerBinaries: opened.binaries,
            signal: options.signal,
        }));
        check(options.signal);
        const database = semanticToDatabase(semantic);
        try {
            check(options.signal);
            return { database, settings: opened.settings };
        }
        catch (error) {
            database.dispose();
            throw error;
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
 * A fresh protected-value stream key and stream are created per save. The database is not
 * mutated, but callers must not mutate it concurrently with a save. The key and
 * settings are snapshotted. Expected failures throw `KeePassError` with a
 * stable `kind`; unexpected non-library host exceptions propagate unchanged.
 * no partial output is returned. Cancellation is checked between serialization
 * and transport stages and between payload blocks. An active crypto primitive
 * cannot be interrupted.
 */
export async function saveDatabase(database, compositeKey, profile, options = {}) {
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
        if (!Number.isSafeInteger(kdf.rounds) || kdf.rounds < 1 || kdf.rounds > 10_000_000) {
            throw invalidArgument("Invalid KDBX save settings");
        }
    }
    else if (kdf.kind === "argon2d" || kdf.kind === "argon2id") {
        if (!Number.isSafeInteger(kdf.memoryKiB) || kdf.memoryKiB < 8 * kdf.parallelism ||
            kdf.memoryKiB > 65_536 || !Number.isSafeInteger(kdf.iterations) ||
            kdf.iterations < 1 || kdf.iterations > 100 ||
            !Number.isSafeInteger(kdf.parallelism) || kdf.parallelism < 1 ||
            kdf.parallelism > 16 || kdf.memoryKiB * kdf.iterations > 16_777_216)
            throw invalidArgument("Invalid KDBX save settings");
    }
    else
        throw invalidArgument("Invalid KDBX save settings");
}
