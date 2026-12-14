import { aesCbcDecrypt, aesCbcEncrypt, aesKdf, argon2Async, chacha20, sha256Sync, sha512Sync, wipeBytes, } from "@neotales/crypto";
import { VariantDictionary } from "../variant_dictionary.js";
import { KdbxHeaderError } from "../mod.js";
import { authenticateHeader, compressPayload, decompressPayload, extractOuterHeaderFields, FramingError, parseInnerHeader, readHmacBlocks, serializeInnerHeader, serializeOuterHeader, verifyAuthenticatedHeader, writeHmacBlocks, } from "../framing/mod.js";
import { KeePassError } from "../errors.js";
import { DEFAULT_LIMITS, validateLimits, } from "../limits.js";
import { createInnerStream } from "../inner_stream.js";
const cat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
};
function copyBinaries(binaries) {
    if (!Array.isArray(binaries)) {
        throw new KeePassError("invalid_argument", "Invalid attachment records.");
    }
    const copies = [];
    let totalBytes = 0;
    try {
        for (const binary of binaries) {
            if (binary === null || typeof binary !== "object" ||
                !(binary.data instanceof Uint8Array) ||
                typeof binary.protected !== "boolean" ||
                binary.data.length > LIMIT - totalBytes) {
                throw new KeePassError("resource_limit", "Attachment records exceed the size limit.");
            }
            totalBytes += binary.data.length;
            copies.push({
                data: Uint8Array.from(binary.data),
                protected: binary.protected,
            });
        }
        return copies;
    }
    catch (error) {
        for (const copy of copies)
            wipeBytes(copy.data);
        throw error;
    }
}
const uuidAes = Uint8Array.of(0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea);
const uuidArgon2d = Uint8Array.of(0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c);
const uuidArgon2id = Uint8Array.of(0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6);
const LIMIT = 64 * 1024 * 1024;
function checkpoint(signal) {
    if (signal?.aborted) {
        throw new KeePassError("cancelled", "KDBX operation cancelled");
    }
}
const streamContexts = new WeakMap();
/**
 * Runs protected-value work with a context-owned stream and disposes it on return.
 *
 * @param context Live opaque stream context.
 * @param operation Work performed with the stream.
 * @returns The operation's result.
 * @throws {KeePassError} If the context is unknown or disposed.
 * @example
 * ```ts
 * import { InnerRandomStream } from "@neotales/keepass";
 * const useStream = (stream: InnerRandomStream) => stream.dispose();
 * ```
 */
export async function withInnerStream(context, operation) {
    const state = streamContexts.get(context);
    if (state === undefined) {
        throw new KeePassError("invalid_argument", "Unknown inner stream context.");
    }
    const stream = createInnerStream(state.streamId, state.key);
    try {
        return await operation(stream);
    }
    finally {
        stream.dispose();
    }
}
/**
 * Creates an opaque fresh-stream context for one encrypted save.
 *
 * @param streamId Protected-value stream algorithm identifier.
 * @returns Context owning a randomly generated key.
 * @throws {KeePassError} If the random source returns an invalid buffer.
 * @throws {TypeError} If the host random source rejects the request.
 * @example
 * ```ts
 * import type { Kdbx4SaveSettings } from "@neotales/keepass";
 * const streamId: Kdbx4SaveSettings["streamId"] = 2;
 * ```
 */
export function createInnerStreamContext(streamId) {
    const context = Object.freeze({});
    streamContexts.set(context, {
        streamId,
        key: randomBytes(32),
    });
    return context;
}
/**
 * Disposes key material owned by an opaque stream context.
 *
 * @param context Context to dispose; unknown or disposed contexts are ignored.
 * @example
 * ```ts
 * import { Database } from "@neotales/keepass";
 * new Database().dispose();
 * ```
 */
export function disposeInnerStreamContext(context) {
    const state = streamContexts.get(context);
    if (state === undefined)
        return;
    wipeBytes(state.key);
    streamContexts.delete(context);
}
function randomBytes(length) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
        throw new KeePassError("invalid_argument", "Random source returned an invalid buffer.");
    }
    return Uint8Array.from(bytes);
}
/**
 * Seals XML bytes as an authenticated KDBX4 in-memory document.
 * XML and inner header together are limited to 64 MiB. Cancellation is
 * cooperative between stages; an active cryptographic primitive may finish.
 *
 * @param xml XML payload bytes.
 * @param options Composite key, settings, attachments and optional abort signal.
 * @returns Authenticated encrypted KDBX bytes.
 * @throws {KeePassError} For invalid arguments, resource limits, unsupported framing, or cancellation.
 * @throws {CryptoError} If a cryptographic primitive fails.
 * @throws {TypeError} If a host cryptographic or compression operation rejects its arguments.
 * @throws {RangeError} If the host cannot allocate a required buffer.
 * @example
 * ```ts
 * import { Database, saveDatabase } from "@neotales/keepass";
 * const bytes = await saveDatabase(new Database(), new Uint8Array(32));
 * ```
 */
export async function sealKdbx4(xml, options) {
    if (!(xml instanceof Uint8Array) || xml.length > LIMIT ||
        !(options?.compositeKey instanceof Uint8Array) ||
        options.compositeKey.length !== 32) {
        throw new KeePassError("invalid_argument", "Invalid synthetic XML or composite key.");
    }
    if ((options.cipher !== undefined && options.cipher !== "aes-256-cbc" &&
        options.cipher !== "chacha20") ||
        (options.compression !== undefined && options.compression !== "none" &&
            options.compression !== "gzip") ||
        (options.version !== undefined && options.version !== "4.0" &&
            options.version !== "4.1")) {
        throw new KeePassError("invalid_argument", "Unsupported KDBX save setting.");
    }
    const kdf = options.kdf === undefined ? undefined : { ...options.kdf };
    if (kdf !== undefined && kdf.kind !== "aes-kdf" &&
        kdf.kind !== "argon2d" && kdf.kind !== "argon2id") {
        throw new KeePassError("invalid_argument", "Unsupported KDF setting.");
    }
    let xmlCopy;
    let keyCopy;
    let binaryCopies = [];
    let contextCopy;
    try {
        checkpoint(options.signal);
        xmlCopy = Uint8Array.from(xml);
        keyCopy = Uint8Array.from(options.compositeKey);
        binaryCopies = copyBinaries(options.binaries ?? []);
        const contextState = options.innerStreamContext === undefined
            ? undefined
            : streamContexts.get(options.innerStreamContext);
        if (options.innerStreamContext !== undefined && contextState === undefined) {
            throw new KeePassError("invalid_argument", "Unknown inner stream context.");
        }
        contextCopy = contextState === undefined
            ? undefined
            : createContextCopy(contextState);
        try {
            return await sealKdbx4Owned(xmlCopy, {
                ...options,
                compositeKey: keyCopy,
                kdf,
                binaries: binaryCopies,
                innerStreamContext: contextCopy,
                signal: options.signal,
            });
        }
        catch (error) {
            throw publicTransportError(error);
        }
    }
    finally {
        if (xmlCopy !== undefined)
            wipeBytes(xmlCopy);
        if (keyCopy !== undefined)
            wipeBytes(keyCopy);
        for (const binary of binaryCopies)
            wipeBytes(binary.data);
        if (contextCopy !== undefined)
            disposeInnerStreamContext(contextCopy);
    }
}
function createContextCopy(state) {
    const context = Object.freeze({});
    streamContexts.set(context, {
        streamId: state.streamId,
        key: Uint8Array.from(state.key),
    });
    return context;
}
async function sealKdbx4Owned(xml, options) {
    if (!(xml instanceof Uint8Array) || xml.length > LIMIT ||
        !(options?.compositeKey instanceof Uint8Array) ||
        options.compositeKey.length !== 32) {
        throw new KeePassError("invalid_argument", "Invalid synthetic XML or composite key.");
    }
    const random = (n) => randomBytes(n);
    checkpoint(options.signal);
    const kdf = options.kdf ?? { kind: "aes-kdf", rounds: 600_000 };
    const seed = random(32);
    const scratch = [seed];
    try {
        let transformSeed;
        let d;
        if (kdf.kind === "aes-kdf") {
            const rounds = kdf.rounds;
            if (!Number.isSafeInteger(rounds) || rounds < 1 || rounds > 10_000_000) {
                throw new KeePassError("resource_limit", "AES-KDF rounds exceed the limit.");
            }
            transformSeed = random(32);
            scratch.push(transformSeed);
            d = new VariantDictionary([
                { key: "$UUID", value: { type: 0x42, value: uuidAes } },
                { key: "S", value: { type: 0x42, value: transformSeed } },
                { key: "R", value: { type: 0x05, value: BigInt(rounds) } },
            ]).write();
            scratch.push(d);
        }
        else {
            const { memoryKiB, iterations, parallelism } = kdf;
            if (!Number.isSafeInteger(parallelism) || parallelism < 1 ||
                parallelism > 16 ||
                !Number.isSafeInteger(memoryKiB) || memoryKiB < 8 * parallelism ||
                memoryKiB > 65_536 ||
                !Number.isSafeInteger(iterations) || iterations < 1 ||
                iterations > 100 ||
                memoryKiB * iterations > 16_777_216) {
                throw new KeePassError("resource_limit", "Argon2id costs exceed the limit.");
            }
            transformSeed = random(32);
            scratch.push(transformSeed);
            d = new VariantDictionary([
                {
                    key: "$UUID",
                    value: {
                        type: 0x42,
                        value: kdf.kind === "argon2id" ? uuidArgon2id : uuidArgon2d,
                    },
                },
                { key: "S", value: { type: 0x42, value: transformSeed } },
                { key: "M", value: { type: 0x05, value: BigInt(memoryKiB) * 1024n } },
                { key: "I", value: { type: 0x05, value: BigInt(iterations) } },
                { key: "P", value: { type: 0x04, value: parallelism } },
                { key: "V", value: { type: 0x04, value: 0x13 } },
            ]).write();
            scratch.push(d);
        }
        const cipher = options.cipher ?? "aes-256-cbc";
        const iv = random(cipher === "aes-256-cbc" ? 16 : 12);
        scratch.push(iv);
        const resumed = options.innerStreamContext === undefined
            ? undefined
            : streamContexts.get(options.innerStreamContext);
        if (options.innerStreamContext !== undefined && resumed === undefined) {
            throw new KeePassError("invalid_argument", "Unknown inner stream context.");
        }
        const streamKey = resumed === undefined
            ? random(32)
            : Uint8Array.from(resumed.key);
        scratch.push(streamKey);
        if (!streamKey.length) {
            throw new KeePassError("invalid_argument", "Inner stream key is empty.");
        }
        const header = serializeOuterHeader({
            version: options.version ?? "4.1",
            cipher,
            compression: options.compression ?? "none",
            masterSeed: seed,
            encryptionIv: iv,
            kdfDictionary: d,
        });
        scratch.push(header);
        const transformed = kdf.kind === "aes-kdf"
            ? await aesKdf(options.compositeKey, transformSeed, kdf.rounds)
            : await argon2Async(options.compositeKey, transformSeed, {
                variant: kdf.kind,
                iterations: kdf.iterations,
                memoryKiB: kdf.memoryKiB,
                parallelism: kdf.parallelism,
                tagLength: 32,
            });
        scratch.push(transformed);
        checkpoint(options.signal);
        const cipherKey = sha256Sync(cat(seed, transformed));
        const hmacBase = sha512Sync(cat(seed, transformed, Uint8Array.of(1)));
        scratch.push(cipherKey, hmacBase);
        let inner;
        try {
            inner = serializeInnerHeader(resumed?.streamId ?? 2, streamKey, options.binaries ?? [], LIMIT);
        }
        finally {
            wipeBytes(streamKey);
        }
        scratch.push(inner);
        if (inner.length > LIMIT - xml.length) {
            throw new KeePassError("resource_limit", "Synthetic document exceeds the size limit.");
        }
        const payload = cat(inner, xml);
        scratch.push(payload);
        const compressed = await compressPayload(payload, options.compression ?? "none", LIMIT, options.signal);
        scratch.push(compressed);
        checkpoint(options.signal);
        let encrypted;
        if (cipher === "aes-256-cbc") {
            encrypted = await aesCbcEncrypt(cipherKey, iv, compressed);
        }
        else {
            encrypted = chacha20(cipherKey, iv, compressed);
        }
        scratch.push(encrypted);
        checkpoint(options.signal);
        const frame = await authenticateHeader(header, hmacBase);
        scratch.push(frame);
        checkpoint(options.signal);
        const blocks = await writeHmacBlocks(encrypted, hmacBase, {
            maxBytes: LIMIT,
            checkpoint: () => checkpoint(options.signal),
        });
        scratch.push(blocks);
        checkpoint(options.signal);
        return cat(frame, blocks);
    }
    finally {
        for (const bytes of scratch)
            wipeBytes(bytes);
    }
}
/**
 * Authenticates the header and every payload block before decryption or decompression.
 * Input and key are copied. Cancellation is cooperative between operations and
 * blocks; an active cryptographic primitive may finish before abort is observed.
 *
 * @param input KDBX4 file bytes.
 * @param options Composite key, resource ceilings, and optional abort signal.
 * @returns Decrypted XML, attachments, stream context, and save settings.
 * @throws {KeePassError} For malformed, truncated or unsupported input, resource limits, authentication failure, or cancellation.
 * @throws {CryptoError} If a cryptographic primitive fails.
 * @throws {TypeError} If a host cryptographic or compression operation rejects its arguments.
 * @throws {RangeError} If the host cannot allocate a required buffer.
 * @example
 * ```ts
 * import { openDatabase } from "@neotales/keepass";
 * const open = (bytes: Uint8Array, key: Uint8Array) => openDatabase(bytes, key);
 * ```
 */
export async function openKdbx4(input, options) {
    const maxBytes = options?.maxBytes ?? LIMIT;
    if (!(input instanceof Uint8Array) ||
        !(options?.compositeKey instanceof Uint8Array) ||
        options.compositeKey.length !== 32 ||
        !Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > LIMIT ||
        input.length > maxBytes + 1024 * 1024) {
        throw new KeePassError("resource_limit", "KDBX input exceeds configured bounds.");
    }
    if (options.limits !== undefined)
        validateLimits(options.limits);
    let inputCopy;
    let keyCopy;
    try {
        inputCopy = Uint8Array.from(input);
        keyCopy = Uint8Array.from(options.compositeKey);
        try {
            return await openKdbx4Owned(inputCopy, {
                compositeKey: keyCopy,
                maxBytes,
                maxKdfRounds: options.maxKdfRounds,
                limits: options.limits,
                signal: options.signal,
            });
        }
        catch (error) {
            throw publicTransportError(error);
        }
    }
    finally {
        if (inputCopy !== undefined)
            wipeBytes(inputCopy);
        if (keyCopy !== undefined)
            wipeBytes(keyCopy);
    }
}
function publicTransportError(error) {
    if (error instanceof KeePassError)
        return error;
    let kind;
    if (error instanceof FramingError) {
        kind = error.code === "MALFORMED"
            ? "malformed"
            : error.code === "TRUNCATED"
                ? "truncated"
                : error.code === "LIMIT"
                    ? "resource_limit"
                    : error.code === "AUTHENTICATION"
                        ? "authentication"
                        : error.code === "UNSUPPORTED"
                            ? "unsupported"
                            : error.code === "CANCELLED"
                                ? "cancelled"
                                : "runtime";
    }
    else if (error instanceof KdbxHeaderError) {
        kind = error.code === "TRUNCATED_HEADER"
            ? "truncated"
            : error.code === "HEADER_LIMIT"
                ? "resource_limit"
                : error.code === "UNSUPPORTED_HEADER"
                    ? "unsupported"
                    : "malformed";
    }
    if (kind !== undefined) {
        return new KeePassError(kind, kind === "runtime"
            ? "KDBX transport runtime failure."
            : "KDBX transport operation failed.", { cause: error });
    }
    return error;
}
async function openKdbx4Owned(input, options) {
    const limits = options.limits ?? DEFAULT_LIMITS;
    validateLimits(limits);
    const payloadMaximum = options.maxBytes ?? LIMIT;
    // Resolved limits can only tighten the explicit options, never loosen them.
    const maximum = Math.min(payloadMaximum, limits.maxDecompressedBytes);
    const inputMaximum = Math.min(maximum + 1024 * 1024, limits.maxInputBytes);
    checkpoint(options.signal);
    if (!(input instanceof Uint8Array) ||
        !(options?.compositeKey instanceof Uint8Array) ||
        input.length > inputMaximum ||
        options.compositeKey.length !== 32 ||
        !Number.isSafeInteger(payloadMaximum) || payloadMaximum < 1 ||
        payloadMaximum > LIMIT ||
        !Number.isSafeInteger(maximum) || maximum < 1 ||
        (options.maxKdfRounds !== undefined &&
            (!Number.isSafeInteger(options.maxKdfRounds) ||
                options.maxKdfRounds < 1 || options.maxKdfRounds > 10_000_000))) {
        throw new KeePassError("resource_limit", "KDBX input exceeds configured bounds.");
    }
    const extracted = extractOuterHeaderFields(input);
    const headerOffset = extracted.bytesRead;
    const headerBytes = extracted.rawHeader;
    const parsed = extracted.header;
    if (headerBytes.length > limits.maxHeaderBytes) {
        throw new KeePassError("resource_limit", "KDBX header exceeds configured limits.");
    }
    const dictBytes = extracted.kdfDictionary;
    if (extracted.preservedFields.length > 0) {
        throw new KeePassError("unsupported", "KDBX header contains fields this transport cannot preserve.");
    }
    const entries = VariantDictionary.read(dictBytes).items;
    const get = (key) => entries.find((item) => item.key === key)?.value;
    const uuid = get("$UUID");
    let transformed;
    let kdfSettings;
    if (!uuid || uuid.type !== 0x42 || uuid.value.length !== 16) {
        throw new KeePassError("unsupported", "Unsupported KDF parameters.");
    }
    if (uuid.value.every((byte, i) => byte === uuidAes[i])) {
        if (entries.length !== 3 ||
            entries.some(({ key }) => !["$UUID", "S", "R"].includes(key)))
            throw new KeePassError("unsupported", "Unsupported AES-KDF parameters.");
        const salt = get("S"), iter = get("R");
        if (!salt || salt.type !== 0x42 || !iter || iter.type !== 0x05) {
            throw new KeePassError("malformed", "Invalid AES-KDF parameters.");
        }
        const rounds = Number(iter.value);
        const aesRoundsCap = Math.min(options.maxKdfRounds ?? limits.maxAesKdfRounds, limits.maxAesKdfRounds);
        if (!Number.isSafeInteger(rounds) || rounds < 1 ||
            rounds > aesRoundsCap) {
            throw new KeePassError("resource_limit", "AES-KDF rounds exceed configured limit.");
        }
        try {
            transformed = await aesKdf(options.compositeKey, salt.value, rounds);
            checkpoint(options.signal);
        }
        catch (error) {
            if (typeof transformed !== "undefined")
                wipeBytes(transformed);
            throw error;
        }
        kdfSettings = { kind: "aes-kdf", rounds };
    }
    else {
        const variant = uuid.value.every((byte, i) => byte === uuidArgon2id[i])
            ? "argon2id"
            : uuid.value.every((byte, i) => byte === uuidArgon2d[i])
                ? "argon2d"
                : undefined;
        if (variant === undefined) {
            throw new KeePassError("unsupported", "Unsupported KDF.");
        }
        if (entries.length !== 6 ||
            entries.some(({ key }) => !["$UUID", "S", "M", "I", "P", "V"].includes(key)))
            throw new KeePassError("unsupported", "Unsupported Argon2 parameters.");
        const salt = get("S"), mem = get("M"), iter = get("I"), lanes = get("P"), version = get("V");
        if (!salt || salt.type !== 0x42 || !mem || mem.type !== 0x05 || !iter ||
            iter.type !== 0x05 || !lanes || lanes.type !== 0x04 ||
            !version || version.type !== 0x04 || version.value !== 0x13)
            throw new KeePassError("malformed", "Invalid Argon2id parameters.");
        const parallelism = lanes.value;
        // Compare in BigInt so attacker-controlled header values cannot overflow
        // Number precision on their way to the configured ceilings. All checks
        // run BEFORE argon2Async: memory, iterations, lanes, and total work
        // (memoryKiB * iterations <= maxArgon2WorkKibPasses) must fit the
        // resolved limits supplied by the caller.
        const memoryKiBBig = mem.value / 1024n;
        if (mem.value % 1024n !== 0n ||
            !Number.isSafeInteger(parallelism) || parallelism < 1 ||
            memoryKiBBig < BigInt(8 * parallelism) ||
            memoryKiBBig > BigInt(limits.maxArgon2MemoryKiB) ||
            iter.value < 1n || iter.value > BigInt(limits.maxArgon2Iterations) ||
            parallelism > limits.maxArgon2Lanes ||
            memoryKiBBig * iter.value > BigInt(limits.maxArgon2WorkKibPasses)) {
            throw new KeePassError("resource_limit", "Argon2id costs exceed configured limits.");
        }
        const memoryKiB = Number(memoryKiBBig), iterations = Number(iter.value);
        try {
            transformed = await argon2Async(options.compositeKey, salt.value, { variant, memoryKiB, iterations, parallelism, tagLength: 32 });
            checkpoint(options.signal);
        }
        catch (error) {
            if (typeof transformed !== "undefined")
                wipeBytes(transformed);
            throw error;
        }
        kdfSettings = { kind: variant, memoryKiB, iterations, parallelism };
    }
    const master = extracted.masterSeed, iv = extracted.encryptionIv;
    const cipherKey = sha256Sync(cat(master, transformed)), hmacBase = sha512Sync(cat(master, transformed, Uint8Array.of(1)));
    let ciphertext;
    try {
        checkpoint(options.signal);
        await verifyAuthenticatedHeader(input.subarray(0, headerOffset + 64), hmacBase);
        checkpoint(options.signal);
        ciphertext = await readHmacBlocks(input.subarray(headerOffset + 64), hmacBase, { maxBytes: maximum, checkpoint: () => checkpoint(options.signal) });
        checkpoint(options.signal);
    }
    catch (error) {
        wipeBytes(transformed, cipherKey, hmacBase, ciphertext);
        throw error;
    }
    let plain;
    let unpacked;
    let inner;
    try {
        checkpoint(options.signal);
        if (parsed.cipher === "aes-256-cbc") {
            plain = await aesCbcDecrypt(cipherKey, iv, ciphertext);
        }
        else {
            plain = chacha20(cipherKey, iv, ciphertext);
        }
        checkpoint(options.signal);
        unpacked = await decompressPayload(plain, parsed.compression, maximum, LIMIT, options.signal);
        checkpoint(options.signal);
        inner = parseInnerHeader(unpacked, maximum);
    }
    catch (error) {
        wipeBytes(transformed, cipherKey, hmacBase, ciphertext, ...(typeof plain === "undefined" ? [] : [plain]), ...(typeof unpacked === "undefined" ? [] : [unpacked]));
        if (error instanceof Error && error.message.includes("padding")) {
            throw new KeePassError("authentication", "KDBX decryption failed.");
        }
        throw error;
    }
    if (plain === undefined || unpacked === undefined || inner === undefined) {
        throw new KeePassError("malformed", "KDBX transport state is incomplete.");
    }
    wipeBytes(transformed, cipherKey, hmacBase, ciphertext, plain);
    const context = Object.freeze({});
    const xml = Uint8Array.from(unpacked.subarray(inner.bytesRead));
    const binaries = copyBinaries(inner.binaries);
    streamContexts.set(context, {
        streamId: inner.streamId,
        key: Uint8Array.from(inner.streamKey),
    });
    wipeBytes(unpacked, inner.streamKey, transformed, cipherKey, hmacBase, ciphertext, plain);
    return {
        xml,
        binaries,
        innerStreamContext: context,
        settings: {
            version: 1,
            formatVersion: parsed.version,
            cipher: parsed.cipher,
            compression: parsed.compression,
            streamId: inner.streamId,
            kdf: kdfSettings,
        },
    };
}
