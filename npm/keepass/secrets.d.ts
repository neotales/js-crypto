declare const inspect: unique symbol;
export interface SecretOptions {
    onDispose?: () => void;
}
export declare class SecretBytes {
    private encrypted;
    private key;
    private nonce;
    private plaintextLength;
    private disposed;
    private readonly onDispose;
    constructor(plaintext: Uint8Array, options?: SecretOptions);
    get length(): number;
    get isDisposed(): boolean;
    reveal(): Uint8Array;
    withRevealed<T>(operation: (value: Uint8Array) => T): T;
    clone(): SecretBytes;
    dispose(): void;
    [Symbol.dispose](): void;
    [inspect](): string;
    /** Redacted serialization: never emits secret bytes or plaintext. */
    toJSON(): string;
    toString(): string;
}
export declare class SecretString {
    private readonly bytes;
    constructor(value: string, options?: SecretOptions);
    get length(): number;
    get isDisposed(): boolean;
    reveal(): string;
    withRevealed<T>(operation: (value: string) => T): T;
    clone(): SecretString;
    dispose(): void;
    [Symbol.dispose](): void;
    toJSON(): string;
    toString(): string;
    [inspect](): string;
}
export declare class ProtectedValue {
    private readonly value;
    constructor(value: Uint8Array | string, options?: SecretOptions);
    static fromBytes(value: Uint8Array, options?: SecretOptions): ProtectedValue;
    static fromText(value: string, options?: SecretOptions): ProtectedValue;
    get length(): number;
    get isDisposed(): boolean;
    revealBytes(): Uint8Array;
    revealText(): string;
    withRevealedBytes<T>(operation: (value: Uint8Array) => T): T;
    withRevealedText<T>(operation: (value: string) => T): T;
    clone(): ProtectedValue;
    dispose(): void;
    [Symbol.dispose](): void;
    [inspect](): string;
    /** Redacted serialization; use `revealBytes` for intentional access. */
    toJSON(): string;
    toString(): string;
}
export { SecretBytes as Secret };
export { ProtectedValue as SecretValue };
