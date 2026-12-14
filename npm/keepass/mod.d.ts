/** Supported KDBX4 outer ciphers. */
export type OuterCipher = "aes-256-cbc" | "chacha20";
/** Supported KDBX4 key derivation function identifiers. */
export type KdfKind = "aes-kdf" | "argon2d" | "argon2id";
/** Parsed public KDBX4 file header metadata; contains no decrypted database data. */
export interface Kdbx4Header {
    /** KDBX format version. */
    readonly version: "4.0" | "4.1";
    /** Outer encryption cipher. */
    readonly cipher: OuterCipher;
    /** Key derivation algorithm. */
    readonly kdf: KdfKind;
    /** Payload compression algorithm. */
    readonly compression: "none" | "gzip";
    /** Number of outer header bytes consumed. */
    readonly bytesRead: number;
}
/** Stable error code exposed by {@link KdbxHeaderError}. */
export type KdbxHeaderErrorCode = "MALFORMED_HEADER" | "TRUNCATED_HEADER" | "UNSUPPORTED_HEADER" | "HEADER_LIMIT" | "INVALID_UTF8";
/** Error parsing an untrusted KDBX header. */
export declare class KdbxHeaderError extends Error {
    /** Stable header failure code. */
    readonly code: KdbxHeaderErrorCode;
    /**
     * Creates a header error.
     *
     * @param code Stable failure code.
     * @param message Description of the failure.
     * @throws {TypeError} If the runtime cannot construct the error.
     * @example
     * ```ts
     * import { KdbxHeaderError } from "@neotales/keepass";
     * const error = new KdbxHeaderError("MALFORMED_HEADER", "Invalid header");
     * ```
     */
    constructor(code: KdbxHeaderErrorCode, message: string);
}
/**
 * Parses only the public outer header of a KDBX4 file, without authenticating,
 * decrypting, or validating the encrypted payload.
 *
 * This does not authenticate, decrypt, or validate the encrypted payload and
 * must not be used as evidence that a file is safe or that a password is valid.
 * The header is limited to 1 MiB and 64 fields; the rest of a larger file is
 * not read or copied. Malformed/unsupported headers fail with
 * {@link KdbxHeaderError}.
 *
 * @param input KDBX file bytes.
 * @returns Unauthenticated public header metadata.
 * @throws {KdbxHeaderError} If the header is malformed, truncated, unsupported, too large, or contains invalid UTF-8.
 * @example
 * ```ts
 * import { readKdbx4Header } from "@neotales/keepass";
 * const parse = (bytes: Uint8Array) => readKdbx4Header(bytes);
 * ```
 */
export declare function readKdbx4Header(input: Uint8Array): Kdbx4Header;
export { Database, MergeStrategy } from "./database.ts";
export { BinaryPool, CustomData, CustomIcon, DeletedObject, Entry, Field, Group, Metadata, } from "./metadata.ts";
export type { Attachment, AutoType, AutoTypeAssociation, BinaryRecord, KeePassTimes, } from "./metadata.ts";
export { PathComparison, PathError, PathOptions } from "./path.ts";
export { entriesByPath, findEntryByPath, findGroupByPath } from "./path.ts";
export { KeePassColor, KeePassTimestamp, KeePassUuid } from "./primitives.ts";
export { VariantDictionary } from "./variant_dictionary.ts";
export type { VariantItem, VariantValue } from "./variant_dictionary.ts";
export { InnerRandomStream } from "./inner_stream.ts";
export type { InnerStreamId } from "./inner_stream.ts";
export { KeePassError } from "./errors.ts";
export type { KeePassErrorCode, KeePassFailureKind as KeePassErrorKind, KeePassLimitDetail, } from "./errors.ts";
export type { KeePassFailureKind } from "./errors.ts";
export { DEFAULT_LIMITS, resolveLimits } from "./limits.ts";
export type { KeePassLimits } from "./limits.ts";
export { ProtectedValue, SecretBytes, SecretString } from "./secrets.ts";
export { decodeOtpSecret, encodeOtpSecret, formatOtpUri, hotp, OtpError, parseOtpUri, totp, verifyHotp, verifyTotp, } from "./otp.ts";
export type { HotpParams, OtpAlgorithm, OtpEncoder, OtpOptions, OtpUri, TotpOptions, TotpParams, } from "./otp.ts";
export { exportSemanticXml, exportXml, importXml, parseSemanticDocument, parseSemanticXml, } from "./xml.ts";
export type { SemanticAutoType, SemanticAutoTypeAssociation, SemanticBinary, SemanticCustomData, SemanticCustomDataItem, SemanticCustomIcon, SemanticDatabase, SemanticDeletedObject, SemanticEntry, SemanticField, SemanticGroup, SemanticLegacyBinary, SemanticMeta, SemanticTimes, SemanticXmlOptions, } from "./xml.ts";
export type { XmlDocument, XmlNode } from "./xml/ast.ts";
export type { XmlParserOptions } from "./xml/parser.ts";
export { type Kdbx4Options, type Kdbx4Profile, type KeePassSaveOptions, openDatabase, saveDatabase, } from "./file/kdbx4.ts";
export type { Kdbx4KdfParameters, Kdbx4SaveSettings } from "./transport/mod.ts";
export { readLegacyDatabase, writeLegacyDatabase } from "./file/legacy.ts";
export type { LegacyDatabaseReadOptions, LegacyDatabaseWriteOptions, LegacyKdbx3OptIn, } from "./file/legacy.ts";
export type { LegacySaveSettings } from "./legacy/document.ts";
export { DEFAULT_LEGACY_DOCUMENT_LIMITS } from "./legacy/document.ts";
export type { LegacyDocumentLimits } from "./legacy/document.ts";
export type { LegacyLimits } from "./legacy/codec.ts";
