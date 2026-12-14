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
export class KeePassUuid {
    static ZERO = new KeePassUuid(new Uint8Array(16));
    bytes;
    constructor(bytes) {
        if (bytes.length !== 16) {
            throw invalidArgument("a KDBX UUID must contain 16 bytes");
        }
        this.bytes = Uint8Array.from(bytes);
    }
    static fromBytes(bytes) {
        return new KeePassUuid(bytes);
    }
    static fromBase64(value) {
        const bytes = base64ToBytes(value);
        if (bytes.length !== 16) {
            throw malformed("a KDBX UUID must decode to 16 bytes");
        }
        return new KeePassUuid(bytes);
    }
    toBase64() {
        return bytesToBase64(this.bytes);
    }
}
export class KeePassTimestamp {
    static fromUnixSeconds(seconds) {
        return seconds + 62_135_596_800;
    }
    static toUnixSeconds(value) {
        return value - 62_135_596_800;
    }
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
export class KeePassColor {
    rgb;
    constructor(rgb) {
        this.rgb = rgb;
    }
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
