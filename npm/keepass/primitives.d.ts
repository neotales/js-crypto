/** Lazy codec facades: delegate to the runtime codec on each use, never constructed at module top level. */
declare const textEncoder: TextEncoder;
declare const textDecoder: TextDecoder;
declare function bytesToBase64(bytes: Uint8Array): string;
declare function base64ToBytes(value: string): Uint8Array;
export declare class KeePassUuid {
    static readonly ZERO: KeePassUuid;
    readonly bytes: Uint8Array;
    constructor(bytes: Uint8Array);
    static fromBytes(bytes: Uint8Array): KeePassUuid;
    static fromBase64(value: string): KeePassUuid;
    toBase64(): string;
}
export declare class KeePassTimestamp {
    static fromUnixSeconds(seconds: number): number;
    static toUnixSeconds(value: number): number;
    static encode(value: number): Uint8Array;
    static decode(bytes: Uint8Array): number;
}
export declare class KeePassColor {
    readonly rgb: [number, number, number] | undefined;
    constructor(rgb?: [number, number, number]);
    static parse(value: string): KeePassColor;
    toString(): string;
}
export declare function parseNullableBoolean(value: string): boolean | undefined;
export declare function formatNullableBoolean(value: boolean | undefined): string;
export declare function parseTags(value: string): string[];
export declare function formatTags(tags: readonly string[]): string;
export { base64ToBytes, bytesToBase64, textDecoder, textEncoder };
