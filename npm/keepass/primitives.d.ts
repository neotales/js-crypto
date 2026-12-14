/** Lazy codec facades: delegate to the runtime codec on each use, never constructed at module top level. */
declare const textEncoder: TextEncoder;
declare const textDecoder: TextDecoder;
declare function bytesToBase64(bytes: Uint8Array): string;
declare function base64ToBytes(value: string): Uint8Array;
/** A 16-byte KDBX UUID. */
export declare class KeePassUuid {
    /** UUID consisting entirely of zero bytes. */
    static readonly ZERO: KeePassUuid;
    /** UUID bytes, copied from the input on construction. */
    readonly bytes: Uint8Array;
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
    constructor(bytes: Uint8Array);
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
    static fromBytes(bytes: Uint8Array): KeePassUuid;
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
    static fromBase64(value: string): KeePassUuid;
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
    toBase64(): string;
}
/** Conversions for KDBX timestamps, in seconds since year 1. */
export declare class KeePassTimestamp {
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
    static fromUnixSeconds(seconds: number): number;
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
    static toUnixSeconds(value: number): number;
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
    static encode(value: number): Uint8Array;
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
    static decode(bytes: Uint8Array): number;
}
/** Optional RGB color in KeePass XML notation. */
export declare class KeePassColor {
    /** RGB components, or undefined for an unset color. */
    readonly rgb: [number, number, number] | undefined;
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
    constructor(rgb?: [number, number, number]);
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
    static parse(value: string): KeePassColor;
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
    toString(): string;
}
export declare function parseNullableBoolean(value: string): boolean | undefined;
export declare function formatNullableBoolean(value: boolean | undefined): string;
export declare function parseTags(value: string): string[];
export declare function formatTags(tags: readonly string[]): string;
export { base64ToBytes, bytesToBase64, textDecoder, textEncoder };
