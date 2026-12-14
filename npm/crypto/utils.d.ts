export type Bytes = Uint8Array<ArrayBuffer>;
export declare function wipeBytes(...values: ({
    fill(value: number): void;
} | undefined)[]): void;
export declare function isDetached(bytes: Uint8Array): boolean;
/** Reject detached buffers (silently empty in JS) before reading them. */
export declare function assertAttachedBytes(bytes: Uint8Array): void;
export declare function assertNotSharedBuffer(bytes: Uint8Array): void;
export declare const MAX_RANDOM_BYTES = 8388608;
export declare function randomBytes(length: number): Bytes;
