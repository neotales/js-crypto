/**
 * Lazy UTF-8 and RFC 4648 Base64 codecs.
 *
 * `TextEncoder`/`TextDecoder` are resolved lazily on first use (never at
 * module top level) and fall back to strict pure-JS implementations when the
 * host lacks them (QuickJS-ng, JerryScript, and other minimal embedded JS engines).
 * Wire formats are unchanged: UTF-8 encoding is deterministic and Base64 is
 * canonical RFC 4648 with padding.
 */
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
export declare function utf8Encode(input: string): Uint8Array<ArrayBuffer>;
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
export declare function utf8Decode(input: Uint8Array, fatal?: boolean): string;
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
export declare function base64Encode(bytes: Uint8Array): string;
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
export declare function base64Decode(input: string): Uint8Array<ArrayBuffer>;
/** Base64url (unpadded) encode/decode helpers. */
export declare function base64UrlEncode(bytes: Uint8Array): string;
export declare function base64UrlDecode(input: string): Uint8Array<ArrayBuffer>;
/** ASCII bytes without a codec (bytes are char codes; input must be ASCII). */
export declare function asciiBytes(input: string): Uint8Array<ArrayBuffer>;
