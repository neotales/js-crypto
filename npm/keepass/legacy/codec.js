/** Bounded KDBX 3.0/3.1 framing helpers. This module performs no cryptography
 * other than SHA-256 checksums required by the legacy hashed-block container.
 * Hashed-block framing is adapted from the MIT-licensed Neotales
 * `jsr/keepass/hashed_blocks.ts` implementation;
 * Rust wire conventions are cross-checked against `rs-keepass`'s `wire.rs`. */
export const DEFAULT_LEGACY_LIMITS = {
    maxInputBytes: 64 * 1024 * 1024,
    maxHeaderBytes: 1024 * 1024,
    maxBlocks: 1 << 20,
    maxBlockBytes: 1024 * 1024,
    maxPayloadBytes: 64 * 1024 * 1024,
};
/** A bounded legacy-frame error. Messages never include input bytes. */
export class LegacyCodecError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = "LegacyCodecError";
        this.code = code;
    }
}
const SIG1 = 0x9aa2d903;
const SIG2 = 0xb54bfb67;
const CRLF = [13, 10, 13, 10];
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
export function readKdbx3Header(data, options = {}) {
    const limits = limitsWith(options);
    if (data.length > limits.maxInputBytes) {
        limit("KDBX input exceeds the configured limit.");
    }
    if (data.length < 12)
        truncated();
    if (u32(data, 0) !== SIG1 || u32(data, 4) !== SIG2) {
        malformed("Invalid KDBX signatures.");
    }
    const rawVersion = u32(data, 8);
    if (rawVersion !== 0x00030000 && rawVersion !== 0x00030001) {
        unsupported("Only KDBX 3.0 and 3.1 headers are supported.");
    }
    const fields = new Map();
    let offset = 12;
    while (true) {
        if (offset >= data.length)
            truncated();
        const id = data[offset++];
        if (offset + 2 > data.length)
            truncated();
        const length = u16(data, offset);
        offset += 2;
        if (length > limits.maxHeaderBytes) {
            limit("KDBX header field exceeds the configured limit.");
        }
        if (offset + length > data.length)
            truncated();
        const value = data.subarray(offset, offset + length);
        offset += length;
        if (offset - 12 > limits.maxHeaderBytes) {
            limit("KDBX header exceeds the configured limit.");
        }
        if (id === 0) {
            if (length !== 0 && !equal(value, Uint8Array.from(CRLF))) {
                malformed("Invalid KDBX header terminator.");
            }
            break;
        }
        if (fields.has(id))
            malformed("Duplicate KDBX header field.");
        fields.set(id, value);
    }
    const cipher = required(fields, 2);
    if (cipher.length !== 16)
        malformed("Invalid KDBX cipher identifier.");
    const compressionBytes = required(fields, 3);
    if (compressionBytes.length !== 4 || compressionBytes[0] > 1 ||
        compressionBytes[1] !== 0 || compressionBytes[2] !== 0 ||
        compressionBytes[3] !== 0) {
        unsupported("Unsupported KDBX compression.");
    }
    const masterSeed = exact(fields, 4, 32);
    const transformSeed = exact(fields, 5, 32);
    const roundsBytes = exact(fields, 6, 8);
    const transformRounds = u64BigInt(roundsBytes);
    const iv = required(fields, 7);
    if (iv.length !== 16)
        malformed("KDBX 3 AES IV must be 16 bytes.");
    const innerStreamKey = exact(fields, 8, 32);
    const streamStartBytes = exact(fields, 9, 32);
    const streamIdBytes = exact(fields, 10, 4);
    const innerStreamId = u32(streamIdBytes, 0);
    const knownIds = new Set([2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const unknownFields = [...fields]
        .filter(([id]) => !knownIds.has(id))
        .map(([id, value]) => ({ id, value: new Uint8Array(value) }));
    return {
        version: rawVersion === 0x00030000 ? "3.0" : "3.1",
        cipher: new Uint8Array(cipher),
        compression: compressionBytes[0],
        masterSeed: new Uint8Array(masterSeed),
        transformSeed: new Uint8Array(transformSeed),
        transformRounds,
        iv: new Uint8Array(iv),
        innerStreamKey: new Uint8Array(innerStreamKey),
        streamStartBytes: new Uint8Array(streamStartBytes),
        innerStreamId,
        unknownFields,
        bytesRead: offset,
    };
}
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
export function writeKdbx3Header(header, options = {}) {
    const limits = limitsWith(options);
    if (header.version !== "3.0" && header.version !== "3.1") {
        unsupported("Only KDBX 3.0 and 3.1 headers can be written.");
    }
    const version = header.version === "3.0" ? 0x00030000 : 0x00030001;
    if (header.cipher.length !== 16 ||
        header.compression !== 0 && header.compression !== 1 ||
        header.masterSeed.length !== 32 || header.transformSeed.length !== 32 ||
        header.iv.length !== 16 || header.innerStreamKey.length !== 32 ||
        header.streamStartBytes.length !== 32 ||
        !Number.isInteger(header.innerStreamId) ||
        header.innerStreamId < 0 || header.innerStreamId > 0xffffffff ||
        header.transformRounds < 0n || header.transformRounds > 0xffffffffffffffffn) {
        malformed("Invalid KDBX 3 header field.");
    }
    const fields = [
        [2, header.cipher],
        [3, Uint8Array.of(header.compression, 0, 0, 0)],
        [4, header.masterSeed],
        [5, header.transformSeed],
        [6, fromU64(header.transformRounds)],
        [7, header.iv],
        [8, header.innerStreamKey],
        [9, header.streamStartBytes],
        [10, fromU32(header.innerStreamId)],
    ];
    const usedIds = new Set(fields.map(([id]) => id));
    for (const field of header.unknownFields ?? []) {
        if (!Number.isInteger(field.id) || field.id < 1 || field.id > 255 ||
            usedIds.has(field.id) || field.value.length > 0xffff) {
            malformed("Invalid or duplicate preserved KDBX header field.");
        }
        usedIds.add(field.id);
        fields.push([field.id, field.value]);
    }
    const bodyLength = fields.reduce((sum, [_, value]) => sum + 3 + value.length, 3);
    if (bodyLength > limits.maxHeaderBytes) {
        limit("KDBX header exceeds the configured limit.");
    }
    const size = 12 + bodyLength;
    const output = new Uint8Array(size);
    putU32(output, 0, SIG1);
    putU32(output, 4, SIG2);
    putU32(output, 8, version);
    let offset = 12;
    for (const [id, value] of fields) {
        output[offset++] = id;
        putU16(output, offset, value.length);
        offset += 2;
        output.set(value, offset);
        offset += value.length;
    }
    output[offset++] = 0;
    putU16(output, offset, 0);
    return output;
}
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
export function readStreamStart(data, marker) {
    if (marker.length !== 32) {
        malformed("KDBX stream-start marker must be 32 bytes.");
    }
    if (data.length < 32)
        truncated();
    if (!equal(data.subarray(0, 32), marker)) {
        throw new LegacyCodecError("CHECKSUM", "KDBX stream-start marker mismatch.");
    }
    return new Uint8Array(data.subarray(32));
}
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
export async function readHashedBlocks(data, options = {}, signal) {
    const limits = limitsWith(options);
    checkCancelled(signal);
    if (data.length > limits.maxInputBytes) {
        limit("KDBX input exceeds the configured limit.");
    }
    const snapshot = new Uint8Array(data);
    let offset = 0, expected = 0, total = 0;
    const chunks = [];
    try {
        while (true) {
            checkCancelled(signal);
            if (offset + 40 > snapshot.length)
                truncated();
            const index = u32(snapshot, offset);
            const hash = new Uint8Array(snapshot.subarray(offset + 4, offset + 36));
            const length = i32(snapshot, offset + 36);
            offset += 40;
            if (index !== expected || length < 0) {
                wipe(hash);
                malformed("Invalid KDBX hashed block header.");
            }
            if (length > limits.maxBlockBytes) {
                wipe(hash);
                limit("KDBX block exceeds the configured limit.");
            }
            if (length === 0) {
                if (hash.some((byte) => byte !== 0)) {
                    wipe(hash);
                    malformed("Invalid KDBX hashed terminal block.");
                }
                wipe(hash);
                if (offset !== snapshot.length) {
                    malformed("Trailing KDBX hashed block data.");
                }
                checkCancelled(signal);
                return concatenate(chunks, total);
            }
            if (expected >= limits.maxBlocks || total + length > limits.maxPayloadBytes) {
                wipe(hash);
                limit("KDBX block count or payload exceeds the configured limit.");
            }
            if (offset + length > snapshot.length) {
                wipe(hash);
                truncated();
            }
            const block = new Uint8Array(snapshot.subarray(offset, offset + length));
            offset += length;
            const digestInput = new Uint8Array(block);
            let digest;
            try {
                digest = new Uint8Array(await crypto.subtle.digest("SHA-256", digestInput.buffer));
                checkCancelled(signal);
                if (!equal(hash, digest)) {
                    throw new LegacyCodecError("CHECKSUM", "KDBX block checksum mismatch.");
                }
                chunks.push(block);
                total += length;
                expected++;
            }
            catch (error) {
                wipe(block);
                checkCancelled(signal);
                throw error;
            }
            finally {
                wipe(hash, digestInput);
                if (digest)
                    wipe(digest);
            }
        }
    }
    finally {
        wipe(snapshot, ...chunks);
    }
}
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
export async function writeHashedBlocks(data, blockSize, options = {}, signal) {
    const limits = limitsWith(options);
    checkCancelled(signal);
    if (!Number.isSafeInteger(blockSize) || blockSize < 1 ||
        blockSize > limits.maxBlockBytes) {
        limit("Invalid KDBX block size.");
    }
    if (data.length > limits.maxPayloadBytes) {
        limit("KDBX payload exceeds the configured limit.");
    }
    const snapshot = new Uint8Array(data);
    const count = Math.ceil(snapshot.length / blockSize);
    if (count > limits.maxBlocks) {
        limit("KDBX block count exceeds the configured limit.");
    }
    const output = new Uint8Array(snapshot.length + (count + 1) * 40);
    let sourceOffset = 0, targetOffset = 0;
    let completed = false;
    try {
        for (let index = 0; index < count; index++) {
            checkCancelled(signal);
            const block = snapshot.subarray(sourceOffset, Math.min(sourceOffset + blockSize, snapshot.length));
            putU32(output, targetOffset, index);
            const digestInput = new Uint8Array(block);
            let digest;
            try {
                digest = new Uint8Array(await crypto.subtle.digest("SHA-256", digestInput.buffer));
                checkCancelled(signal);
                output.set(digest, targetOffset + 4);
                putU32(output, targetOffset + 36, block.length);
                output.set(block, targetOffset + 40);
                sourceOffset += block.length;
                targetOffset += 40 + block.length;
            }
            finally {
                wipe(digestInput);
                if (digest)
                    wipe(digest);
            }
        }
        checkCancelled(signal);
        putU32(output, targetOffset, count);
        completed = true;
        return output;
    }
    finally {
        wipe(snapshot);
        if (!completed)
            wipe(output);
    }
}
function limitsWith(input) {
    const limits = { ...DEFAULT_LEGACY_LIMITS, ...input };
    if (Object.values(limits).some((value) => !Number.isSafeInteger(value) || value <= 0)) {
        limit("KDBX limits must be positive safe integers.");
    }
    return limits;
}
function required(fields, id) {
    const value = fields.get(id);
    if (!value)
        malformed(`Missing KDBX header field ${id}.`);
    return value;
}
function exact(fields, id, length) {
    const value = required(fields, id);
    if (value.length !== length) {
        malformed(`Invalid KDBX header field ${id} length.`);
    }
    return value;
}
function equal(a, b) {
    if (a.length !== b.length)
        return false;
    let difference = 0;
    for (let i = 0; i < a.length; i++)
        difference |= a[i] ^ b[i];
    return difference === 0;
}
function concatenate(chunks, length) {
    const out = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}
function u16(data, offset) {
    return data[offset] | data[offset + 1] << 8;
}
function u32(data, offset) {
    return (data[offset] | data[offset + 1] << 8 | data[offset + 2] << 16 |
        data[offset + 3] << 24) >>> 0;
}
function i32(data, offset) {
    return data[offset] | data[offset + 1] << 8 | data[offset + 2] << 16 |
        data[offset + 3] << 24;
}
function u64BigInt(data) {
    let value = 0n;
    for (let i = 7; i >= 0; i--)
        value = value << 8n | BigInt(data[i]);
    return value;
}
function putU16(data, offset, value) {
    data[offset] = value & 255;
    data[offset + 1] = value >>> 8;
}
function putU32(data, offset, value) {
    data[offset] = value & 255;
    data[offset + 1] = value >>> 8;
    data[offset + 2] = value >>> 16;
    data[offset + 3] = value >>> 24;
}
function fromU32(value) {
    const out = new Uint8Array(4);
    putU32(out, 0, value);
    return out;
}
function fromU64(value) {
    const out = new Uint8Array(8);
    for (let i = 0; i < 8; i++) {
        out[i] = Number(value & 255n);
        value >>= 8n;
    }
    return out;
}
function malformed(message) {
    throw new LegacyCodecError("MALFORMED", message);
}
function truncated() {
    throw new LegacyCodecError("TRUNCATED", "KDBX input is truncated.");
}
function unsupported(message) {
    throw new LegacyCodecError("UNSUPPORTED", message);
}
function limit(message) {
    throw new LegacyCodecError("LIMIT", message);
}
function checkCancelled(signal) {
    if (signal?.aborted) {
        throw new LegacyCodecError("CANCELLED", "KDBX operation was cancelled.");
    }
}
function wipe(...values) {
    for (const value of values)
        value.fill(0);
}
