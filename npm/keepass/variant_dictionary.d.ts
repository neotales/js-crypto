/** A KDBX variant value, discriminated by its wire type identifier. */
export type VariantValue = {
    type: 0x04;
    value: number;
} | {
    type: 0x05;
    value: bigint;
} | {
    type: 0x08;
    value: boolean;
} | {
    type: 0x0c;
    value: number;
} | {
    type: 0x0d;
    value: bigint;
} | {
    type: 0x18;
    value: string;
} | {
    type: 0x42;
    value: Uint8Array;
};
/** A named variant dictionary value. */
export interface VariantItem {
    /** Nonempty dictionary key. */
    readonly key: string;
    /** Typed value associated with the key. */
    readonly value: VariantValue;
}
/** An ordered collection of uniquely named KDBX variant values. */
export declare class VariantDictionary {
    /** Dictionary entries in insertion order. */
    readonly items: readonly VariantItem[];
    /**
     * Creates a dictionary, copying byte-array values.
     *
     * @param items Initial entries; defaults to an empty collection.
     * @throws {KeePassError} With code `KEEPASS_MALFORMED` for empty or duplicate keys.
     * @example
     * ```ts
     * import { VariantDictionary } from "@neotales/keepass";
     * const dictionary = new VariantDictionary();
     * ```
     */
    constructor(items?: Iterable<VariantItem>);
    /**
     * Looks up a value by its exact key.
     *
     * @param key Key to find.
     * @returns The value, with bytes copied, or undefined when absent.
     * @throws {TypeError} If a byte value was externally corrupted so it cannot be copied.
     * @example
     * ```ts
     * import { VariantDictionary } from "@neotales/keepass";
     * const value = new VariantDictionary().get("key");
     * ```
     */
    get(key: string): VariantValue | undefined;
    /**
     * Returns a new dictionary with the entry appended or replaced.
     *
     * @param item Entry to insert.
     * @returns A new dictionary.
     * @throws {KeePassError} With code `KEEPASS_MALFORMED` for an empty key.
     * @example
     * ```ts
     * import { VariantDictionary } from "@neotales/keepass";
     * const next = new VariantDictionary().with({ key: "n", value: { type: 4, value: 1 } });
     * ```
     */
    with(item: VariantItem): VariantDictionary;
    /**
     * Parses a complete KDBX variant dictionary.
     *
     * @param data Encoded dictionary bytes.
     * @param maxValueBytes Maximum byte length of each key or value; defaults to 1 MiB.
     * @returns The parsed dictionary.
     * @throws {KeePassError} With code `KEEPASS_MALFORMED` for invalid, truncated, oversized,
     * duplicate, or non-UTF-8 input, or `KEEPASS_UNSUPPORTED` for an unknown value type.
     * @example
     * ```ts
     * import { VariantDictionary } from "@neotales/keepass";
     * const dictionary = VariantDictionary.read(new Uint8Array([0, 1, 0]));
     * ```
     */
    static read(data: Uint8Array, maxValueBytes?: number): VariantDictionary;
    /**
     * Encodes this dictionary in the KDBX variant format.
     *
     * @returns Newly allocated encoded bytes.
     * @throws {KeePassError} With code `KEEPASS_INVALID` for out-of-range integer values.
     * @example
     * ```ts
     * import { VariantDictionary } from "@neotales/keepass";
     * const bytes = new VariantDictionary().write();
     * ```
     */
    write(): Uint8Array;
}
