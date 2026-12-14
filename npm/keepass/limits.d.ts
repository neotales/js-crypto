/** Resource ceilings applied while processing a KeePass database. */
export interface KeePassLimits {
    /** Maximum input size in bytes. */
    maxInputBytes: number;
    /** Maximum header size in bytes. */
    maxHeaderBytes: number;
    /** Maximum AES-KDF rounds. */
    maxAesKdfRounds: number;
    /** Maximum Argon2 memory in KiB. */
    maxArgon2MemoryKiB: number;
    /** Maximum Argon2 iterations. */
    maxArgon2Iterations: number;
    /** Maximum Argon2 parallel lanes. */
    maxArgon2Lanes: number;
    /** Maximum decompressed payload size in bytes. */
    maxDecompressedBytes: number;
    /** Maximum number of blocks. */
    maxBlocks: number;
    /** Maximum size of one block in bytes. */
    maxBlockBytes: number;
    /** Maximum XML length in JavaScript UTF-16 code units. */
    maxXmlChars: number;
    /** Maximum XML nesting depth. */
    maxXmlDepth: number;
    /** Maximum binary data size in bytes. */
    maxBinaryBytes: number;
    /** Maximum number of binary records. */
    maxBinaryRecords: number;
    /** Maximum Argon2 memory-times-iterations work in KiB-passes. */
    maxArgon2WorkKibPasses: number;
    /** Maximum number of entries. */
    maxEntries: number;
}
/** Default resource ceilings used when no override is supplied. */
export declare const DEFAULT_LIMITS: Readonly<KeePassLimits>;
/**
 * Validates resource ceilings without modifying the input.
 *
 * @param limits Limits to validate; defaults to {@link DEFAULT_LIMITS}.
 * @throws {KeePassError} With code `KEEPASS_INVALID` for invalid ceilings.
 * @example
 * ```ts
 * import { resolveLimits } from "@neotales/keepass";
 * resolveLimits();
 * ```
 */
export declare function validateLimits(limits?: KeePassLimits): void;
/**
 * Merges resource ceiling overrides with the defaults and validates the result.
 *
 * @param limits Optional overrides.
 * @returns A new complete limits object.
 * @throws {KeePassError} With code `KEEPASS_INVALID` for invalid ceilings.
 * @example
 * ```ts
 * import { resolveLimits } from "@neotales/keepass";
 * const limits = resolveLimits({ maxEntries: 1000 });
 * ```
 */
export declare function resolveLimits(limits?: Partial<KeePassLimits>): KeePassLimits;
