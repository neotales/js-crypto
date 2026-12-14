/** Supported KDBX4 outer ciphers. */
export type OuterCipher = "aes-256-cbc" | "chacha20";
/** Supported KDBX4 key derivation function identifiers. */
export type KdfKind = "aes-kdf" | "argon2d" | "argon2id";
/** Parsed public KDBX4 file header metadata; contains no decrypted database data. */
export interface Kdbx4Header {
    readonly version: "4.0" | "4.1";
    readonly cipher: OuterCipher;
    readonly kdf: KdfKind;
    readonly compression: "none" | "gzip";
    readonly bytesRead: number;
}
/** Stable error code exposed by {@link KdbxHeaderError}. */
export type KdbxHeaderErrorCode = "MALFORMED_HEADER" | "TRUNCATED_HEADER" | "UNSUPPORTED_HEADER" | "HEADER_LIMIT" | "INVALID_UTF8";
/** Error parsing an untrusted KDBX header. */
export declare class KdbxHeaderError extends Error {
    readonly code: KdbxHeaderErrorCode;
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
 */
export declare function readKdbx4Header(input: Uint8Array): Kdbx4Header;
export { Database, MergeStrategy } from "./database.ts";
export { BinaryPool, CustomData, CustomIcon, DeletedObject, Entry, Field, Group, Metadata, } from "./metadata.ts";
export type { Attachment, AutoType, AutoTypeAssociation, KeePassTimes, } from "./metadata.ts";
export { PathComparison, PathError, PathOptions } from "./path.ts";
export { entriesByPath, findEntryByPath, findGroupByPath } from "./path.ts";
export { KeePassColor, KeePassTimestamp, KeePassUuid } from "./primitives.ts";
export { VariantDictionary } from "./variant_dictionary.ts";
export { KeePassError } from "./errors.ts";
export type { KeePassErrorCode, KeePassFailureKind as KeePassErrorKind, KeePassLimitDetail } from "./errors.ts";
export type { KeePassFailureKind } from "./errors.ts";
export { DEFAULT_LIMITS, resolveLimits } from "./limits.ts";
export type { KeePassLimits } from "./limits.ts";
export { ProtectedValue, SecretBytes, SecretString } from "./secrets.ts";
export { decodeOtpSecret, encodeOtpSecret, formatOtpUri, hotp, OtpError, parseOtpUri, totp, verifyHotp, verifyTotp, } from "./otp.ts";
export type { HotpParams, OtpAlgorithm, OtpOptions, OtpUri, TotpOptions, TotpParams } from "./otp.ts";
export { exportSemanticXml, exportXml, importXml, parseSemanticDocument, parseSemanticXml, } from "./xml.ts";
export type { SemanticDatabase, SemanticEntry, SemanticGroup, SemanticMeta, SemanticXmlOptions, } from "./xml.ts";
export { openDatabase, saveDatabase, type Kdbx4Options, type Kdbx4Profile, type KeePassSaveOptions, } from "./file/kdbx4.ts";
export { readLegacyDatabase, writeLegacyDatabase, } from "./file/legacy.ts";
export type { LegacyDatabaseReadOptions, LegacyDatabaseWriteOptions, LegacyKdbx3OptIn, } from "./file/legacy.ts";
export type { LegacySaveSettings } from "./legacy/document.ts";
export { DEFAULT_LEGACY_DOCUMENT_LIMITS } from "./legacy/document.ts";
export type { LegacyDocumentLimits } from "./legacy/document.ts";
