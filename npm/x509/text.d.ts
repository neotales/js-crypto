/**
 * Lazy UTF-8 and RFC 4648 Base64 codecs.
 *
 * `TextEncoder`/`TextDecoder` are resolved lazily on first use (never at
 * module top level) and fall back to strict pure-JS implementations when the
 * host lacks them (QuickJS-ng, JerryScript, and other minimal embedded JS engines).
 * Wire formats are unchanged: UTF-8 encoding is deterministic and Base64 is
 * canonical RFC 4648 with padding.
 */
/** Encode a string as UTF-8. Pure-JS fallback when `TextEncoder` is absent. */
export declare function utf8Encode(input: string): Uint8Array<ArrayBuffer>;
/** Decode UTF-8 strictly (fatal) by default; `fatal:false` replaces invalid sequences with U+FFFD. */
export declare function utf8Decode(input: Uint8Array, fatal?: boolean): string;
/** Canonical RFC 4648 Base64 encode (chunked, no O(n^2) concatenation). */
export declare function base64Encode(bytes: Uint8Array): string;
/** RFC 4648 Base64 decode. Native `Uint8Array.fromBase64` used when present and canonical-checked by re-encode option. */
export declare function base64Decode(input: string): Uint8Array<ArrayBuffer>;
/** Base64url (unpadded) encode/decode helpers. */
export declare function base64UrlEncode(bytes: Uint8Array): string;
export declare function base64UrlDecode(input: string): Uint8Array<ArrayBuffer>;
/** ASCII bytes without a codec (bytes are char codes; input must be ASCII). */
export declare function asciiBytes(input: string): Uint8Array<ArrayBuffer>;
