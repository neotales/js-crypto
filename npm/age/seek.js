import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { Decrypter } from "age-encryption";
import { AgeError } from "./errors.js";
import { asciiBytes, utf8Decode } from "./text.js";
const PAYLOAD_LABEL = asciiBytes("payload");
const STREAM_CHUNK_SIZE = 64 * 1024;
const STREAM_TAG_SIZE = 16;
const STREAM_NONCE_SIZE = 16;
const ENCRYPTED_CHUNK_SIZE = STREAM_CHUNK_SIZE + STREAM_TAG_SIZE;
const DEFAULT_MAX_HEADER_BYTES = 1024 * 1024;
const DEFAULT_MAX_CIPHERTEXT_BYTES = 1024 * 1024 * 1024;
const DEFAULT_MAX_READ_BYTES = ENCRYPTED_CHUNK_SIZE;
const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
const HEADER_SCAN_REQUEST_SIZE = 16 * 1024;
const HEADER_MAC_MARKER = [10, 45, 45, 45, 32];
function resolveSeekLimits(limits) {
    const resolved = {
        maxHeaderBytes: limits.maxHeaderBytes ?? DEFAULT_MAX_HEADER_BYTES,
        maxCiphertextBytes: limits.maxCiphertextBytes ??
            DEFAULT_MAX_CIPHERTEXT_BYTES,
        maxReadBytes: limits.maxReadBytes ?? DEFAULT_MAX_READ_BYTES,
        maxOutputBytes: limits.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
    };
    if (!Number.isSafeInteger(resolved.maxHeaderBytes) ||
        resolved.maxHeaderBytes < 1 ||
        !Number.isSafeInteger(resolved.maxCiphertextBytes) ||
        resolved.maxCiphertextBytes < STREAM_NONCE_SIZE + STREAM_TAG_SIZE ||
        !Number.isSafeInteger(resolved.maxReadBytes) ||
        resolved.maxReadBytes < 1 ||
        !Number.isSafeInteger(resolved.maxOutputBytes) ||
        resolved.maxOutputBytes < 0) {
        throw new AgeError("AGE_LIMIT", "invalid age seek limits");
    }
    return resolved;
}
/**
 * Open a detached-header age v1 payload for authenticated random access.
 *
 * Opening authenticates the detached header using upstream `Decrypter.decryptHeader`,
 * derives the STREAM key, and reads/authenticates only the final chunk. `readAt`
 * authenticates each intersecting chunk (and the final chunk was authenticated
 * at open); it does not authenticate unrelated chunks. `verifyEntireFile` scans
 * and authenticates every chunk. Chunk-level checks cannot detect deletion,
 * reordering, or replacement of chunks that were not read; call
 * `verifyEntireFile` when whole-payload integrity is required.
 *
 * `maxReadBytes` bounds one source request; `maxOutputBytes` separately bounds
 * plaintext returned by one `readAt`. Operations may overlap. `dispose()` aborts
 * the signal passed to source reads, zeroes retained key/cache data, and causes
 * pending operations to reject before returning plaintext. A source that ignores
 * cancellation may finish its current I/O, whose result is discarded. Results
 * returned before disposal remain the caller's responsibility. The source is
 * caller-owned and must remain stable for the reader's lifetime.
 *
 * @param header Detached header ending at the MAC line.
 * @param identity Identity used to authenticate the header.
 * @param source Source whose zero-based offsets start at the STREAM nonce.
 * @param limits Independent header, payload, source request, and plaintext output bounds.
 * @returns An authenticated random-access reader.
 * @throws {AgeError} With `AGE_INVALID_INPUT`, `AGE_LIMIT`, `AGE_FORMAT`, or `AGE_AUTH`
 * for invalid input, bounds, header, or header authentication.
 * Source and cryptographic errors can also propagate.
 */
export async function createAgeSeekReaderInternal(header, identity, source, limits = {}) {
    const resolved = resolveSeekLimits(limits);
    if (!(header instanceof Uint8Array)) {
        throw new AgeError("AGE_FORMAT", "detached age header must be a Uint8Array");
    }
    if (source === null || typeof source !== "object" ||
        typeof source.readAt !== "function") {
        throw new AgeError("AGE_INVALID_INPUT", "age payload source must provide readAt");
    }
    if (typeof identity !== "string") {
        throw new AgeError("AGE_INVALID_INPUT", "age identity must be a string");
    }
    const sourceSize = source.size;
    if (!Number.isSafeInteger(sourceSize) ||
        sourceSize < STREAM_NONCE_SIZE + STREAM_TAG_SIZE ||
        sourceSize > resolved.maxCiphertextBytes) {
        throw new AgeError("AGE_LIMIT", "invalid or oversized age payload");
    }
    if (header.length === 0 || header.length > resolved.maxHeaderBytes ||
        header[header.length - 1] !== 10) {
        throw new AgeError("AGE_LIMIT", "invalid or oversized detached age header");
    }
    const ownedHeader = Uint8Array.from(header);
    let headerText;
    try {
        headerText = utf8Decode(ownedHeader, true);
    }
    catch (cause) {
        ownedHeader.fill(0);
        throw new AgeError("AGE_FORMAT", "detached age header is not valid UTF-8", cause);
    }
    const macLineStart = headerText.indexOf("\n--- ");
    if (!headerText.startsWith("age-encryption.org/v1\n") ||
        macLineStart < 0 ||
        macLineStart + 1 + headerText.slice(macLineStart + 1).indexOf("\n") !==
            headerText.length - 1 ||
        headerText.indexOf("\n--- ", macLineStart + 1) >= 0) {
        ownedHeader.fill(0);
        throw new AgeError("AGE_FORMAT", "detached age header must end at its MAC line");
    }
    const decrypter = new Decrypter();
    decrypter.addIdentity(identity);
    // Upstream parses the complete textual header, unwraps its file key, and
    // verifies the header HMAC before returning the key.
    let fileKey;
    try {
        fileKey = await decrypter.decryptHeader(ownedHeader);
    }
    catch (cause) {
        throw new AgeError("AGE_AUTH", "detached age header authentication failed", cause);
    }
    finally {
        ownedHeader.fill(0);
    }
    let nonce = new Uint8Array();
    let payloadKey;
    try {
        nonce = await exactRead(source, 0, STREAM_NONCE_SIZE, resolved.maxReadBytes);
        payloadKey = hkdf(sha256, fileKey, nonce, PAYLOAD_LABEL, 32);
    }
    finally {
        fileKey.fill(0);
        nonce.fill(0);
    }
    const encryptedSize = sourceSize - STREAM_NONCE_SIZE;
    if (encryptedSize < STREAM_TAG_SIZE) {
        payloadKey.fill(0);
        throw new AgeError("AGE_FORMAT", "truncated age STREAM payload");
    }
    const chunkCount = Math.ceil(encryptedSize / ENCRYPTED_CHUNK_SIZE);
    if (!Number.isSafeInteger(chunkCount) || chunkCount < 1) {
        payloadKey.fill(0);
        throw new AgeError("AGE_LIMIT", "age payload has too many STREAM chunks");
    }
    const lastChunkSize = encryptedSize - (chunkCount - 1) * ENCRYPTED_CHUNK_SIZE;
    if (lastChunkSize < STREAM_TAG_SIZE || lastChunkSize > ENCRYPTED_CHUNK_SIZE) {
        payloadKey.fill(0);
        throw new AgeError("AGE_FORMAT", "invalid age STREAM payload length");
    }
    const plaintextSize = encryptedSize - chunkCount * STREAM_TAG_SIZE;
    const lastIndex = chunkCount - 1;
    let cachedIndex = -1;
    let cachedPlaintext = new Uint8Array();
    let disposed = false;
    const abortController = new AbortController();
    function assertOpen() {
        if (disposed) {
            throw new AgeError("AGE_CLOSED", "age seek reader has been disposed");
        }
    }
    async function readChunk(index) {
        assertOpen();
        if (index === cachedIndex)
            return cachedPlaintext.slice();
        const encryptedOffset = index * ENCRYPTED_CHUNK_SIZE;
        const chunkLength = index === lastIndex
            ? lastChunkSize
            : ENCRYPTED_CHUNK_SIZE;
        const encrypted = await exactRead(source, STREAM_NONCE_SIZE + encryptedOffset, chunkLength, resolved.maxReadBytes, abortController.signal);
        let streamNonce = new Uint8Array();
        let plaintext;
        try {
            assertOpen();
            streamNonce = makeStreamNonce(index, index === lastIndex);
            plaintext = chacha20poly1305(payloadKey, streamNonce).decrypt(encrypted);
        }
        finally {
            encrypted.fill(0);
            streamNonce.fill(0);
        }
        const expectedLength = chunkLength - STREAM_TAG_SIZE;
        if (plaintext.length !== expectedLength) {
            plaintext.fill(0);
            throw new AgeError("AGE_AUTH", "age STREAM chunk length is invalid");
        }
        cachedPlaintext.fill(0);
        cachedPlaintext = plaintext;
        cachedIndex = index;
        return cachedPlaintext.slice();
    }
    // The final flag is authenticated as part of opening, even when reads only
    // address earlier chunks. Keep the final plaintext as the one-chunk cache.
    try {
        (await readChunk(lastIndex)).fill(0);
    }
    catch (error) {
        payloadKey.fill(0);
        cachedPlaintext.fill(0);
        throw error;
    }
    const disposeReader = () => {
        if (disposed)
            return;
        disposed = true;
        abortController.abort();
        payloadKey.fill(0);
        cachedPlaintext.fill(0);
        cachedPlaintext = new Uint8Array();
        cachedIndex = -1;
    };
    return {
        plaintextSize,
        async readAt(offset, length) {
            assertOpen();
            if (!Number.isSafeInteger(offset) || offset < 0 ||
                !Number.isSafeInteger(length) || length < 0) {
                throw new RangeError("offset and length must be non-negative safe integers");
            }
            if (offset > plaintextSize) {
                throw new RangeError("age plaintext offset is past EOF");
            }
            const outputLength = Math.min(length, plaintextSize - offset);
            if (outputLength > resolved.maxOutputBytes) {
                throw new RangeError("age read exceeds the configured plaintext output limit");
            }
            if (outputLength === 0)
                return new Uint8Array();
            const end = offset + outputLength;
            const output = new Uint8Array(outputLength);
            let copied = 0;
            try {
                while (offset + copied < end) {
                    const position = offset + copied;
                    const index = Math.floor(position / STREAM_CHUNK_SIZE);
                    const chunk = await readChunk(index);
                    try {
                        assertOpen();
                        const inChunk = position - index * STREAM_CHUNK_SIZE;
                        const count = Math.min(chunk.length - inChunk, output.length - copied);
                        output.set(chunk.subarray(inChunk, inChunk + count), copied);
                        copied += count;
                    }
                    finally {
                        chunk.fill(0);
                    }
                }
                assertOpen();
                return output;
            }
            catch (error) {
                output.fill(0);
                throw error;
            }
        },
        async verifyEntireFile() {
            assertOpen();
            for (let index = 0; index < chunkCount; index++) {
                const chunk = await readChunk(index);
                try {
                    assertOpen();
                }
                finally {
                    chunk.fill(0);
                }
            }
        },
        [Symbol.dispose]: disposeReader,
        dispose: disposeReader,
    };
}
/**
 * Discover a bounded age header in a complete-file source and adapt payload offsets.
 */
export async function openSeekableAgeInternal(source, identity, limits = {}) {
    const resolved = resolveSeekLimits(limits);
    if (source === null || typeof source !== "object" ||
        typeof source.readAt !== "function") {
        throw new AgeError("AGE_INVALID_INPUT", "age file source must provide readAt");
    }
    if (typeof identity !== "string") {
        throw new AgeError("AGE_INVALID_INPUT", "age identity must be a string");
    }
    const sourceSize = source.size;
    const maximumFileSize = resolved.maxHeaderBytes +
        resolved.maxCiphertextBytes;
    if (!Number.isSafeInteger(maximumFileSize) ||
        !Number.isSafeInteger(sourceSize) ||
        sourceSize < STREAM_NONCE_SIZE + STREAM_TAG_SIZE ||
        sourceSize > maximumFileSize) {
        throw new AgeError("AGE_LIMIT", "invalid or oversized age file source");
    }
    const requestLimit = Math.min(resolved.maxReadBytes, HEADER_SCAN_REQUEST_SIZE);
    let ownedHeader = new Uint8Array(Math.min(resolved.maxHeaderBytes, Math.max(1, requestLimit)));
    let position = 0;
    let markerProgress = 0;
    let foundMacMarker = false;
    let headerEnd = -1;
    while (position < resolved.maxHeaderBytes && position < sourceSize) {
        const count = Math.min(requestLimit, resolved.maxHeaderBytes - position, sourceSize - position);
        if (count <= 0)
            break;
        if (position + count > ownedHeader.length) {
            const capacity = Math.min(resolved.maxHeaderBytes, Math.max(position + count, ownedHeader.length * 2));
            const expanded = new Uint8Array(capacity);
            expanded.set(ownedHeader.subarray(0, position));
            ownedHeader.fill(0);
            ownedHeader = expanded;
        }
        const part = await source.readAt(position, count);
        if (!(part instanceof Uint8Array) || part.length !== count) {
            ownedHeader.fill(0);
            throw new AgeError("AGE_FORMAT", "age file source returned an incomplete header read");
        }
        ownedHeader.set(part, position);
        for (let index = 0; index < part.length; index++) {
            const byte = part[index];
            const absolutePosition = position + index;
            if (foundMacMarker) {
                if (byte === 10) {
                    headerEnd = absolutePosition + 1;
                    break;
                }
            }
            else if (byte === HEADER_MAC_MARKER[markerProgress]) {
                markerProgress++;
                if (markerProgress === HEADER_MAC_MARKER.length) {
                    foundMacMarker = true;
                }
            }
            else {
                markerProgress = byte === HEADER_MAC_MARKER[0] ? 1 : 0;
            }
        }
        position += count;
        if (headerEnd >= 0)
            break;
    }
    if (headerEnd < 0) {
        ownedHeader.fill(0);
        throw new AgeError("AGE_LIMIT", "age header is truncated or exceeds maxHeaderBytes");
    }
    const header = ownedHeader.slice(0, headerEnd);
    ownedHeader.fill(0);
    const payloadSize = sourceSize - header.length;
    if (payloadSize > resolved.maxCiphertextBytes) {
        header.fill(0);
        throw new AgeError("AGE_LIMIT", "age payload exceeds maxCiphertextBytes");
    }
    const payloadOffset = header.length;
    const payloadSource = {
        size: payloadSize,
        readAt(offset, length, signal) {
            if (!Number.isSafeInteger(offset) || offset < 0 ||
                !Number.isSafeInteger(length) || length < 0 ||
                offset + length > payloadSize) {
                return Promise.reject(new AgeError("AGE_LIMIT", "age payload range is out of bounds"));
            }
            return source.readAt(payloadOffset + offset, length, signal);
        },
    };
    try {
        return await createAgeSeekReaderInternal(header, identity, payloadSource, resolved);
    }
    finally {
        header.fill(0);
    }
}
/** Construct the per-chunk nonce, with the STREAM final bit when requested. */
function makeStreamNonce(index, final) {
    const nonce = new Uint8Array(12);
    let remaining = index;
    for (let i = 10; i >= 0 && remaining > 0; i--) {
        nonce[i] = remaining % 256;
        remaining = Math.floor(remaining / 256);
    }
    if (remaining !== 0) {
        throw new AgeError("AGE_LIMIT", "age STREAM chunk index overflow");
    }
    if (final)
        nonce[11] = 1;
    return nonce;
}
async function exactRead(source, offset, length, maxReadBytes = DEFAULT_MAX_READ_BYTES, signal) {
    const result = new Uint8Array(length);
    for (let position = 0; position < length;) {
        if (signal?.aborted) {
            result.fill(0);
            throw new AgeError("AGE_CLOSED", "age seek reader has been disposed");
        }
        const count = Math.min(maxReadBytes, length - position);
        const part = await source.readAt(offset + position, count, signal);
        if (signal?.aborted) {
            result.fill(0);
            throw new AgeError("AGE_CLOSED", "age seek reader has been disposed");
        }
        if (!(part instanceof Uint8Array) || part.length !== count) {
            result.fill(0);
            throw new AgeError("AGE_FORMAT", "age payload source returned an incomplete read");
        }
        result.set(part, position);
        position += count;
    }
    return result;
}
