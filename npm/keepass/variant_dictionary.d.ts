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
export interface VariantItem {
    readonly key: string;
    readonly value: VariantValue;
}
export declare class VariantDictionary {
    readonly items: readonly VariantItem[];
    constructor(items?: Iterable<VariantItem>);
    get(key: string): VariantValue | undefined;
    with(item: VariantItem): VariantDictionary;
    static read(data: Uint8Array, maxValueBytes?: number): VariantDictionary;
    write(): Uint8Array;
}
