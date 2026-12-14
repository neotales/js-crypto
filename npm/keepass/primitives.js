import { invalidArgument, malformed } from "./errors.js";
import { base64Decode, base64Encode, utf8Decode, utf8Encode } from "./text.js";
/** Lazy codec facades: delegate to the runtime codec on each use, never constructed at module top level. */
const textEncoder = {
    encode: (input) => utf8Encode(input),
};
const textDecoder = {
    decode: (input) => utf8Decode(input, true),
};
function bytesToBase64(bytes) {
    return base64Encode(bytes);
}
function base64ToBytes(value) {
    try {
        return base64Decode(value);
    }
    catch {
        throw malformed("invalid Base64 value");
    }
}
/** A 16-byte KDBX UUID. */
export class KeePassUuid {
    /** UUID consisting entirely of zero bytes. */
    static ZERO = new KeePassUuid(new Uint8Array(16));
    /** UUID bytes, copied from the input on construction. */
    bytes;
    /**
     * Creates a UUID from 16 bytes.
     *
     * @param bytes UUID bytes to copy.
     * @throws {KeePassError} With code `KEEPASS_INVALID` if the length is not 16.
     * @example
     * ```ts
     * import { KeePassUuid } from "@neotales/keepass";
     * const id = new KeePassUuid(new Uint8Array(16));
     * ```
     */
    constructor(bytes) {
        if (bytes.length !== 16) {
            throw invalidArgument("a KDBX UUID must contain 16 bytes");
        }
        this.bytes = Uint8Array.from(bytes);
    }
    /**
     * Creates a UUID from bytes.
     *
     * @param bytes Exactly 16 UUID bytes.
     * @returns A UUID containing a copy of the bytes.
     * @throws {KeePassError} With code `KEEPASS_INVALID` if the length is not 16.
     * @example
     * ```ts
     * import { KeePassUuid } from "@neotales/keepass";
     * const id = KeePassUuid.fromBytes(new Uint8Array(16));
     * ```
     */
    static fromBytes(bytes) {
        return new KeePassUuid(bytes);
    }
    /**
     * Parses a Base64-encoded UUID.
     *
     * @param value Base64 text encoding 16 bytes.
     * @returns The decoded UUID.
     * @throws {KeePassError} With code `KEEPASS_MALFORMED` for invalid Base64 or length.
     * @example
     * ```ts
     * import { KeePassUuid } from "@neotales/keepass";
     * const id = KeePassUuid.fromBase64("AAAAAAAAAAAAAAAAAAAAAA==");
     * ```
     */
    static fromBase64(value) {
        const bytes = base64ToBytes(value);
        if (bytes.length !== 16) {
            throw malformed("a KDBX UUID must decode to 16 bytes");
        }
        return new KeePassUuid(bytes);
    }
    /**
     * Encodes the UUID as Base64.
     *
     * @returns Base64 text.
     * @throws {TypeError} If the bytes property has been externally replaced with null.
     * @example
     * ```ts
     * import { KeePassUuid } from "@neotales/keepass";
     * const text = KeePassUuid.ZERO.toBase64();
     * ```
     */
    toBase64() {
        return bytesToBase64(this.bytes);
    }
}
/** Conversions for KDBX timestamps, in seconds since year 1. */
export class KeePassTimestamp {
    /**
     * Converts Unix seconds to KDBX seconds.
     *
     * @param seconds Seconds since the Unix epoch.
     * @returns Seconds since year 1.
     * @throws {TypeError} If a bigint is supplied instead of a number.
     * @example
     * ```ts
     * import { KeePassTimestamp } from "@neotales/keepass";
     * const timestamp = KeePassTimestamp.fromUnixSeconds(0);
     * ```
     */
    static fromUnixSeconds(seconds) {
        return seconds + 62_135_596_800;
    }
    /**
     * Converts KDBX seconds to Unix seconds.
     *
     * @param value Seconds since year 1.
     * @returns Seconds since the Unix epoch.
     * @example
     * ```ts
     * import { KeePassTimestamp } from "@neotales/keepass";
     * const seconds = KeePassTimestamp.toUnixSeconds(62135596800);
     * ```
     */
    static toUnixSeconds(value) {
        return value - 62_135_596_800;
    }
    /**
     * Encodes KDBX seconds as eight little-endian bytes.
     *
     * @param value Timestamp as a safe integer in seconds.
     * @returns Encoded timestamp bytes.
     * @throws {KeePassError} With code `KEEPASS_INVALID` if the value is not a safe integer.
     * @example
     * ```ts
     * import { KeePassTimestamp } from "@neotales/keepass";
     * const bytes = KeePassTimestamp.encode(62135596800);
     * ```
     */
    static encode(value) {
        if (!Number.isSafeInteger(value)) {
            throw invalidArgument("a KDBX timestamp must be an integer");
        }
        const output = new Uint8Array(8);
        let remaining = BigInt(value);
        for (let index = 0; index < 8; index++) {
            output[index] = Number(remaining & 255n);
            remaining >>= 8n;
        }
        return output;
    }
    /**
     * Decodes eight little-endian timestamp bytes as an unsigned number.
     *
     * @param bytes Exactly eight encoded bytes.
     * @returns KDBX seconds; values beyond the safe integer range may lose precision.
     * @throws {KeePassError} With code `KEEPASS_INVALID` if the length is not eight.
     * @example
     * ```ts
     * import { KeePassTimestamp } from "@neotales/keepass";
     * const timestamp = KeePassTimestamp.decode(new Uint8Array(8));
     * ```
     */
    static decode(bytes) {
        if (bytes.length !== 8) {
            throw invalidArgument("a KDBX timestamp must contain 8 bytes");
        }
        let value = 0n;
        for (let index = 7; index >= 0; index--) {
            value = (value << 8n) | BigInt(bytes[index]);
        }
        return Number(value);
    }
}
/** Optional RGB color in KeePass XML notation. */
export class KeePassColor {
    /** RGB components, or undefined for an unset color. */
    rgb;
    /**
     * Creates a color from optional RGB components.
     *
     * @param rgb RGB components, or undefined for an unset color.
     * @example
     * ```ts
     * import { KeePassColor } from "@neotales/keepass";
     * const color = new KeePassColor([255, 0, 0]);
     * ```
     */
    constructor(rgb) {
        this.rgb = rgb;
    }
    /**
     * Parses an empty color or a `#RRGGBB` color.
     *
     * @param value Color text.
     * @returns The parsed color.
     * @throws {KeePassError} With code `KEEPASS_MALFORMED` for invalid color text.
     * @example
     * ```ts
     * import { KeePassColor } from "@neotales/keepass";
     * const color = KeePassColor.parse("#FF0000");
     * ```
     */
    static parse(value) {
        if (value.length === 0) {
            return new KeePassColor();
        }
        if (!/^#[0-9a-fA-F]{6}$/.test(value)) {
            throw malformed("color must be #RRGGBB");
        }
        return new KeePassColor([
            Number.parseInt(value.slice(1, 3), 16),
            Number.parseInt(value.slice(3, 5), 16),
            Number.parseInt(value.slice(5, 7), 16),
        ]);
    }
    /**
     * Formats the color as uppercase hexadecimal.
     *
     * @returns `#RRGGBB`, or an empty string when unset.
     * @example
     * ```ts
     * import { KeePassColor } from "@neotales/keepass";
     * const text = KeePassColor.parse("#ff0000").toString();
     * ```
     */
    toString() {
        if (this.rgb === undefined) {
            return "";
        }
        return `#${this.rgb.map((value) => value.toString(16).padStart(2, "0").toUpperCase())
            .join("")}`;
    }
}
export function parseNullableBoolean(value) {
    if (value === "True") {
        return true;
    }
    if (value === "False") {
        return false;
    }
    if (value === "null") {
        return undefined;
    }
    throw malformed("nullable Boolean must be True, False, or null");
}
export function formatNullableBoolean(value) {
    if (value === true) {
        return "True";
    }
    if (value === false) {
        return "False";
    }
    return "null";
}
export function parseTags(value) {
    if (value.length === 0) {
        return [];
    }
    const tags = value.split(";");
    if (tags.some((tag) => tag.length === 0)) {
        throw malformed("a KDBX tag must not be empty");
    }
    return tags;
}
export function formatTags(tags) {
    if (tags.some((tag) => tag.length === 0 || tag.includes(";"))) {
        throw invalidArgument("a KDBX tag must not be empty or contain a semicolon");
    }
    return tags.join(";");
}
export { base64ToBytes, bytesToBase64, textDecoder, textEncoder };
