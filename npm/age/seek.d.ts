import type { AgePayloadSource, AgeSeekLimits, AgeSeekReader } from "./mod.ts";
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
export declare function createAgeSeekReaderInternal(header: Uint8Array, identity: string, source: AgePayloadSource, limits?: AgeSeekLimits): Promise<AgeSeekReader>;
/**
 * Discover a bounded age header in a complete-file source and adapt payload offsets.
 */
export declare function openSeekableAgeInternal(source: AgePayloadSource, identity: string, limits?: AgeSeekLimits): Promise<AgeSeekReader>;
