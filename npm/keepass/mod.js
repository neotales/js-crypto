import { utf8Decode } from "./text.js";
/** Error parsing an untrusted KDBX header. */
export class KdbxHeaderError extends Error {
    /** Stable header failure code. */
    code;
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
    constructor(code, message) {
        super(message);
        this.name = "KdbxHeaderError";
        this.code = code;
    }
}
const SIG1 = 0x9aa2d903;
const SIG2 = 0xb54bfb67;
const AES_CIPHER = Uint8Array.of(0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff);
const CHACHA_CIPHER = Uint8Array.of(0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a);
const AES_KDF = Uint8Array.of(0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea);
const ARGON2D = Uint8Array.of(0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c);
const ARGON2ID = Uint8Array.of(0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6);
const MAX_HEADER_BYTES = 1024 * 1024;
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
export function readKdbx4Header(input) {
    if (!(input instanceof Uint8Array)) {
        throw new KdbxHeaderError("MALFORMED_HEADER", "Expected KDBX bytes.");
    }
    if (input.length < 12)
        throw truncated();
    if (u32(input, 0) !== SIG1 || u32(input, 4) !== SIG2) {
        throw malformed("Invalid KDBX signature.");
    }
    const rawVersion = u32(input, 8);
    let version;
    if (rawVersion === 0x00040000)
        version = "4.0";
    else if (rawVersion === 0x00040001)
        version = "4.1";
    else
        throw unsupported("Only KDBX4.0 and KDBX4.1 headers are supported.");
    let offset = 12;
    const fields = new Map();
    let terminated = false;
    while (offset < input.length) {
        if (offset > MAX_HEADER_BYTES - 5) {
            throw new KdbxHeaderError("HEADER_LIMIT", "KDBX header exceeds the 1 MiB limit.");
        }
        const id = input[offset++];
        if (offset + 4 > input.length)
            throw truncated();
        const length = i32(input, offset);
        offset += 4;
        if (length < 0)
            throw malformed("Negative KDBX header field length.");
        if (length > MAX_HEADER_BYTES || offset + length > input.length) {
            if (length > MAX_HEADER_BYTES) {
                throw new KdbxHeaderError("HEADER_LIMIT", "KDBX header field exceeds the 1 MiB limit.");
            }
            throw truncated();
        }
        const value = input.subarray(offset, offset + length);
        offset += length;
        if (offset > MAX_HEADER_BYTES) {
            throw new KdbxHeaderError("HEADER_LIMIT", "KDBX header exceeds the 1 MiB limit.");
        }
        if (id === 0) {
            if (!equal(value, Uint8Array.of(13, 10, 13, 10))) {
                throw malformed("Invalid KDBX4 header terminator.");
            }
            terminated = true;
            break;
        }
        if (fields.has(id))
            throw malformed("Duplicate KDBX header field.");
        if (fields.size >= 64) {
            throw new KdbxHeaderError("HEADER_LIMIT", "KDBX header has too many fields.");
        }
        fields.set(id, value);
    }
    if (!terminated)
        throw truncated();
    const cipherBytes = required(fields, 2, "cipher");
    const cipher = equal(cipherBytes, AES_CIPHER)
        ? "aes-256-cbc"
        : equal(cipherBytes, CHACHA_CIPHER)
            ? "chacha20"
            : unsupported("Unsupported KDBX4 outer cipher.");
    const compressionBytes = required(fields, 3, "compression");
    if (compressionBytes.length !== 4) {
        throw malformed("Invalid compression field.");
    }
    const compression = compressionBytes[0] === 0 &&
        compressionBytes[1] === 0 &&
        compressionBytes[2] === 0 &&
        compressionBytes[3] === 0
        ? "none"
        : compressionBytes[0] === 1 &&
            compressionBytes[1] === 0 &&
            compressionBytes[2] === 0 &&
            compressionBytes[3] === 0
            ? "gzip"
            : unsupported("Unsupported KDBX4 compression.");
    if (required(fields, 4, "master seed").length !== 32) {
        throw malformed("KDBX4 master seed must be 32 bytes.");
    }
    const iv = required(fields, 7, "encryption IV");
    if (iv.length !== (cipher === "aes-256-cbc" ? 16 : 12)) {
        throw malformed("Invalid KDBX4 encryption IV length.");
    }
    const kdf = readKdf(required(fields, 11, "KDF parameters"));
    return { version, cipher, kdf, compression, bytesRead: offset };
}
export { Database, MergeStrategy } from "./database.js";
export { BinaryPool, CustomData, CustomIcon, DeletedObject, Entry, Field, Group, Metadata, } from "./metadata.js";
export { PathComparison, PathError, PathOptions } from "./path.js";
export { entriesByPath, findEntryByPath, findGroupByPath } from "./path.js";
export { KeePassColor, KeePassTimestamp, KeePassUuid } from "./primitives.js";
export { VariantDictionary } from "./variant_dictionary.js";
export { InnerRandomStream } from "./inner_stream.js";
export { KeePassError } from "./errors.js";
export { DEFAULT_LIMITS, resolveLimits } from "./limits.js";
export { ProtectedValue, SecretBytes, SecretString } from "./secrets.js";
export { decodeOtpSecret, encodeOtpSecret, formatOtpUri, hotp, OtpError, parseOtpUri, totp, verifyHotp, verifyTotp, } from "./otp.js";
export { exportSemanticXml, exportXml, importXml, parseSemanticDocument, parseSemanticXml, } from "./xml.js";
export { openDatabase, saveDatabase, } from "./file/kdbx4.js";
export { readLegacyDatabase, writeLegacyDatabase } from "./file/legacy.js";
export { DEFAULT_LEGACY_DOCUMENT_LIMITS } from "./legacy/document.js";
function readKdf(bytes) {
    // KDBX VariantDictionary v1: version bytes, typed key/value pairs, terminator.
    if (bytes.length < 3 || bytes[0] !== 0 || bytes[1] !== 1) {
        throw malformed("Invalid KDBX KDF dictionary.");
    }
    let offset = 2;
    let uuid;
    const seen = new Set();
    while (offset < bytes.length) {
        const type = bytes[offset++];
        if (type === 0) {
            if (offset !== bytes.length) {
                throw malformed("Trailing KDF dictionary data.");
            }
            if (!uuid)
                throw malformed("KDF dictionary has no UUID.");
            if (equal(uuid, AES_KDF))
                return "aes-kdf";
            if (equal(uuid, ARGON2D))
                return "argon2d";
            if (equal(uuid, ARGON2ID))
                return "argon2id";
            throw unsupported("Unsupported KDBX KDF.");
        }
        if (seen.size >= 64) {
            throw new KdbxHeaderError("HEADER_LIMIT", "KDF dictionary has too many entries.");
        }
        const key = readVariantBytes(bytes, offset);
        offset = key.offset;
        let keyName;
        try {
            keyName = utf8Decode(key.value, true);
        }
        catch {
            throw new KdbxHeaderError("INVALID_UTF8", "KDF dictionary key is not valid UTF-8.");
        }
        if (seen.has(keyName))
            throw malformed("Duplicate KDF dictionary key.");
        seen.add(keyName);
        const value = readVariantBytes(bytes, offset);
        offset = value.offset;
        if (keyName === "$UUID") {
            if (type !== 0x42)
                throw malformed("KDF UUID is not a byte array.");
            uuid = value.value;
        }
    }
    throw truncated();
}
function readVariantBytes(bytes, start) {
    if (start + 4 > bytes.length)
        throw truncated();
    const length = u32(bytes, start);
    const offset = start + 4;
    if (length > MAX_HEADER_BYTES) {
        throw new KdbxHeaderError("HEADER_LIMIT", "KDF dictionary value exceeds the size limit.");
    }
    if (offset + length > bytes.length)
        throw truncated();
    return {
        value: bytes.subarray(offset, offset + length),
        offset: offset + length,
    };
}
function required(fields, id, label) {
    const value = fields.get(id);
    if (value === undefined)
        throw malformed(`Missing KDBX ${label} field.`);
    return value;
}
function equal(left, right) {
    return left.length === right.length &&
        left.every((byte, index) => byte === right[index]);
}
function u32(data, offset) {
    return (data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) |
        (data[offset + 3] << 24)) >>> 0;
}
function i32(data, offset) {
    return data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) |
        (data[offset + 3] << 24);
}
function malformed(message) {
    throw new KdbxHeaderError("MALFORMED_HEADER", message);
}
function truncated() {
    throw new KdbxHeaderError("TRUNCATED_HEADER", "KDBX header is truncated.");
}
function unsupported(message) {
    throw new KdbxHeaderError("UNSUPPORTED_HEADER", message);
}
