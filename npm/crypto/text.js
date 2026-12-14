/**
 * Lazy UTF-8 and RFC 4648 Base64 codecs.
 *
 * `TextEncoder`/`TextDecoder` are resolved lazily on first use (never at
 * module top level) and fall back to strict pure-JS implementations when the
 * host lacks them (QuickJS-ng, JerryScript, and other minimal embedded JS engines).
 * Wire formats are unchanged: UTF-8 encoding is deterministic and Base64 is
 * canonical RFC 4648 with padding.
 */
let encoderSingleton;
let decoderSingleton;
let encoderUnavailable = false;
let decoderUnavailable = false;
function lazyEncoder() {
    if (encoderSingleton)
        return encoderSingleton;
    if (encoderUnavailable)
        return undefined;
    const Ctor = globalThis.TextEncoder;
    if (typeof Ctor !== "function") {
        encoderUnavailable = true;
        return undefined;
    }
    try {
        encoderSingleton = new Ctor();
    }
    catch {
        encoderUnavailable = true;
        return undefined;
    }
    return encoderSingleton;
}
function lazyDecoder() {
    if (decoderSingleton)
        return decoderSingleton;
    if (decoderUnavailable)
        return undefined;
    const Ctor = globalThis.TextDecoder;
    if (typeof Ctor !== "function") {
        decoderUnavailable = true;
        return undefined;
    }
    try {
        decoderSingleton = new Ctor("utf-8", { fatal: true });
    }
    catch {
        decoderUnavailable = true;
        return undefined;
    }
    return decoderSingleton;
}
/**
 * Encode a string as UTF-8. Pure-JS fallback when `TextEncoder` is absent.
 *
 * @param input Text to encode.
 * @returns UTF-8 bytes.
 * @example
 * ```ts
 * import { utf8Encode } from "@neotales/crypto";
 * const bytes = utf8Encode("hello");
 * ```
 */
export function utf8Encode(input) {
    const enc = lazyEncoder();
    if (enc) {
        try {
            return Uint8Array.from(enc.encode(input));
        }
        catch { /* fall through */ }
    }
    const out = [];
    for (let i = 0; i < input.length; i++) {
        let cp = input.charCodeAt(i);
        if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < input.length) {
            const lo = input.charCodeAt(i + 1);
            if (lo >= 0xdc00 && lo <= 0xdfff) {
                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                i++;
            }
            else
                cp = 0xfffd;
        }
        else if (cp >= 0xdc00 && cp <= 0xdfff)
            cp = 0xfffd;
        if (cp < 0x80)
            out.push(cp);
        else if (cp < 0x800)
            out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
        else if (cp < 0x10000) {
            out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
        }
        else {
            out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
        }
    }
    return Uint8Array.from(out);
}
/**
 * Decode UTF-8 strictly (fatal) by default; `fatal:false` replaces invalid sequences with U+FFFD.
 *
 * @param input UTF-8 bytes.
 * @param fatal Whether to reject invalid sequences; defaults to true.
 * @returns Decoded text.
 * @throws {TypeError} If the input is invalid UTF-8 and fatal is true.
 * @example
 * ```ts
 * import { utf8Decode } from "@neotales/crypto";
 * const text = utf8Decode(new Uint8Array([104, 105]));
 * ```
 */
export function utf8Decode(input, fatal = true) {
    const dec = lazyDecoder();
    if (dec) {
        try {
            if (fatal)
                return dec.decode(input);
            // Non-fatal: build a lenient decoder lazily per call shape (cached separately would need state).
            const Ctor = globalThis.TextDecoder;
            if (typeof Ctor === "function")
                return new Ctor("utf-8").decode(input);
        }
        catch {
            if (fatal)
                throw new TypeError("Invalid UTF-8");
        }
    }
    let result = "";
    let i = 0;
    const fail = () => {
        if (fatal)
            throw new TypeError("Invalid UTF-8");
        return "�";
    };
    while (i < input.length) {
        const b0 = input[i];
        if (b0 < 0x80) {
            result += String.fromCharCode(b0);
            i++;
            continue;
        }
        let cp = 0;
        let extra = 0;
        let min = 0;
        if (b0 >= 0xc2 && b0 <= 0xdf) {
            cp = b0 & 0x1f;
            extra = 1;
            min = 0x80;
        }
        else if (b0 >= 0xe0 && b0 <= 0xef) {
            cp = b0 & 0x0f;
            extra = 2;
            min = 0x800;
        }
        else if (b0 >= 0xf0 && b0 <= 0xf4) {
            cp = b0 & 0x07;
            extra = 3;
            min = 0x10000;
        }
        else {
            result += fail();
            i++;
            continue;
        }
        if (i + extra >= input.length) {
            result += fail();
            i++;
            continue;
        }
        let ok = true;
        for (let k = 1; k <= extra; k++) {
            const bk = input[i + k];
            if ((bk & 0xc0) !== 0x80) {
                ok = false;
                break;
            }
            cp = (cp << 6) | (bk & 0x3f);
        }
        if (!ok || cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
            result += fail();
            i++;
            continue;
        }
        result += String.fromCodePoint(cp);
        i += extra + 1;
    }
    return result;
}
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_REV = {};
for (let i = 0; i < 64; i++) {
    B64_REV[B64[i]] = i;
    B64_REV[B64URL[i]] = i;
}
function pureB64Encode(bytes, alphabet, pad) {
    const parts = [];
    let chunk = "";
    for (let i = 0; i < bytes.length; i += 3) {
        const a = bytes[i];
        const b = i + 1 < bytes.length ? bytes[i + 1] : undefined;
        const c = i + 2 < bytes.length ? bytes[i + 2] : undefined;
        chunk += alphabet[a >> 2] + alphabet[((a & 3) << 4) | ((b ?? 0) >> 4)];
        if (b === undefined)
            chunk += pad ? "==" : "";
        else {
            chunk += alphabet[((b & 15) << 2) | ((c ?? 0) >> 6)];
            chunk += c === undefined ? (pad ? "=" : "") : alphabet[c & 63];
        }
        if (chunk.length >= 16384) {
            parts.push(chunk);
            chunk = "";
        }
    }
    parts.push(chunk);
    return parts.join("");
}
function pureB64Decode(input, urlSafe) {
    let pad = 0;
    if (input.endsWith("=="))
        pad = 2;
    else if (input.endsWith("="))
        pad = 1;
    const core = pad ? input.slice(0, -pad) : input;
    if (pad && input.length % 4 !== 0)
        throw new TypeError("Invalid base64");
    if (!pad && urlSafe === false && input.length % 4 === 1) {
        throw new TypeError("Invalid base64");
    }
    const byteLen = Math.floor((core.length * 6) / 8);
    const result = new Uint8Array(byteLen);
    let acc = 0;
    let accBits = 0;
    let pos = 0;
    for (let i = 0; i < core.length; i++) {
        const v = B64_REV[core[i]];
        if (v === undefined)
            throw new TypeError("Invalid base64");
        acc = (acc << 6) | v;
        accBits += 6;
        if (accBits >= 8) {
            accBits -= 8;
            result[pos++] = (acc >>> accBits) & 0xff;
        }
    }
    return result;
}
/**
 * Canonical RFC 4648 Base64 encode (chunked, no O(n^2) concatenation).
 *
 * @param bytes Bytes to encode.
 * @returns Padded Base64 text.
 * @example
 * ```ts
 * import { base64Encode } from "@neotales/crypto";
 * const encoded = base64Encode(new Uint8Array([1, 2]));
 * ```
 */
export function base64Encode(bytes) {
    const toB64 = bytes.toBase64;
    if (typeof toB64 === "function") {
        try {
            return toB64.call(bytes);
        }
        catch { /* fall through */ }
    }
    return pureB64Encode(bytes, B64, true);
}
/**
 * RFC 4648 Base64 decode. Native `Uint8Array.fromBase64` used when present and canonical-checked by re-encode option.
 *
 * @param input Canonical padded Base64 text.
 * @returns Decoded bytes.
 * @throws {TypeError} If the input is invalid or noncanonical Base64.
 * @example
 * ```ts
 * import { base64Decode } from "@neotales/crypto";
 * const bytes = base64Decode("AQI=");
 * ```
 */
export function base64Decode(input) {
    const fromB64 = Uint8Array.fromBase64;
    if (typeof fromB64 === "function") {
        try {
            const bytes = fromB64.call(Uint8Array, input);
            if (base64Encode(bytes) !== input)
                throw new TypeError("Invalid base64");
            return Uint8Array.from(bytes);
        }
        catch { /* fall through to the pure canonical decoder below */ }
    }
    const bytes = pureB64Decode(input, false);
    if (pureB64Encode(bytes, B64, true) !== input) {
        throw new TypeError("Invalid base64");
    }
    return bytes;
}
/** Base64url (unpadded) encode/decode helpers. */
export function base64UrlEncode(bytes) {
    const toB64 = bytes.toBase64;
    if (typeof toB64 === "function") {
        try {
            return toB64.call(bytes, { alphabet: "base64url", omitPadding: true });
        }
        catch { /* fall through */ }
    }
    return pureB64Encode(bytes, B64URL, false);
}
export function base64UrlDecode(input) {
    const fromB64 = Uint8Array.fromBase64;
    if (typeof fromB64 === "function") {
        try {
            const bytes = fromB64.call(Uint8Array, input, {
                alphabet: "base64url",
                omitPadding: true,
            });
            if (base64UrlEncode(bytes) !== input) {
                throw new TypeError("Invalid base64url");
            }
            return Uint8Array.from(bytes);
        }
        catch { /* fall through to the pure canonical decoder below */ }
    }
    // Accept both alphabets in pure path by mapping url chars.
    const std = input.replaceAll("-", "+").replaceAll("_", "/");
    const padded = std + "=".repeat((4 - (std.length % 4)) % 4);
    const bytes = pureB64Decode(padded, true);
    if (base64UrlEncode(bytes) !== input) {
        throw new TypeError("Invalid base64url");
    }
    return bytes;
}
/** ASCII bytes without a codec (bytes are char codes; input must be ASCII). */
export function asciiBytes(input) {
    const out = new Uint8Array(input.length);
    for (let i = 0; i < input.length; i++)
        out[i] = input.charCodeAt(i) & 0xff;
    return out;
}
