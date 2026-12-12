/** MIT-licensed Neotales byte helpers. */
export type Bytes = Uint8Array<ArrayBuffer>;
export declare function wipeBytes(...values: ({
    fill(value: number): void;
} | undefined)[]): void;
export declare function randomBytes(length: number): Bytes;
