declare const inspect: unique symbol;
/** Options for secret ownership. */
export interface SecretOptions {
    /** Called once after the stored buffers are wiped; exceptions propagate. */
    onDispose?: () => void;
}
/** An in-memory encrypted byte secret; dispose it when no longer needed. */
export declare class SecretBytes {
    private encrypted;
    private key;
    private nonce;
    private plaintextLength;
    private disposed;
    private readonly onDispose;
    /**
     * Encrypts a copy of the supplied bytes without modifying the caller's input.
     *
     * @param plaintext Secret bytes.
     * @param options Optional disposal callback.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const secret = new SecretBytes(new Uint8Array([1]));
     * ```
     */
    constructor(plaintext: Uint8Array, options?: SecretOptions);
    /**
     * Gets the original byte length, including after disposal.
     * @returns Byte length.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const length = new SecretBytes(new Uint8Array([1])).length;
     * ```
     */
    get length(): number;
    /**
     * Reports whether this secret has been disposed.
     * @returns Disposal state.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const disposed = new SecretBytes(new Uint8Array([1])).isDisposed;
     * ```
     */
    get isDisposed(): boolean;
    /**
     * Decrypts into a new caller-owned buffer; wipe it after use.
     * @returns Plaintext bytes.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const bytes = new SecretBytes(new Uint8Array([1])).reveal();
     * bytes.fill(0);
     * ```
     */
    reveal(): Uint8Array;
    /**
     * Calls an operation with plaintext, wiping the temporary bytes on return or throw.
     * The callback must not retain the buffer or use it asynchronously.
     * @param operation Synchronous operation on temporary plaintext.
     * @returns The callback result.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed; callback errors also propagate.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const n = new SecretBytes(new Uint8Array([1])).withRevealed((b) => b[0]);
     * ```
     */
    withRevealed<T>(operation: (value: Uint8Array) => T): T;
    /**
     * Creates an independently owned secret without the original disposal callback.
     * @returns Independent clone.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const copy = new SecretBytes(new Uint8Array([1])).clone();
     * ```
     */
    clone(): SecretBytes;
    /**
     * Wipes ciphertext, key and nonce once and invokes the disposal callback.
     * Previously revealed copies are not wiped. Callback errors propagate.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * new SecretBytes(new Uint8Array([1])).dispose();
     * ```
     */
    dispose(): void;
    /**
     * Disposes this secret; callback errors propagate.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * new SecretBytes(new Uint8Array([1]))[Symbol.dispose]();
     * ```
     */
    [Symbol.dispose](): void;
    /**
     * Produces a diagnostic without plaintext.
     * @returns Length and disposal state.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const text = String(new SecretBytes(new Uint8Array([1])));
     * ```
     */
    [inspect](): string;
    /**
     * Redacted serialization: never emits secret bytes or plaintext.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const text = new SecretBytes(new Uint8Array([1])).toJSON();
     * ```
     */
    toJSON(): string;
    /**
     * Produces redacted text.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const text = new SecretBytes(new Uint8Array([1])).toString();
     * ```
     */
    toString(): string;
}
/** An in-memory encrypted UTF-8 string; JavaScript strings cannot be wiped. */
export declare class SecretString {
    private readonly bytes;
    /**
     * Encodes and protects a string.
     * @param value Plaintext string.
     * @param options Optional disposal callback.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const secret = new SecretString("example");
     * ```
     */
    constructor(value: string, options?: SecretOptions);
    /**
     * Gets the UTF-8 byte length, including after disposal.
     * @returns Byte length.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const length = new SecretString("example").length;
     * ```
     */
    get length(): number;
    /**
     * Reports whether this secret has been disposed.
     * @returns Disposal state.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const disposed = new SecretString("example").isDisposed;
     * ```
     */
    get isDisposed(): boolean;
    /**
     * Reveals plaintext as a JavaScript string, which cannot be wiped.
     * @returns Plaintext string.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const text = new SecretString("example").reveal();
     * ```
     */
    reveal(): string;
    /**
     * Calls an operation with plaintext; temporary bytes are wiped, but strings cannot be wiped.
     * @param operation Synchronous operation on plaintext.
     * @returns The callback result.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed; callback errors also propagate.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const n = new SecretString("example").withRevealed((s) => s.length);
     * ```
     */
    withRevealed<T>(operation: (value: string) => T): T;
    /**
     * Creates an independent clone without the original disposal callback.
     * @returns Independent clone.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const copy = new SecretString("example").clone();
     * ```
     */
    clone(): SecretString;
    /**
     * Wipes stored buffers once and invokes the disposal callback.
     * Revealed strings cannot be wiped; callback errors propagate.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * new SecretString("example").dispose();
     * ```
     */
    dispose(): void;
    /**
     * Disposes this secret; callback errors propagate.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * new SecretString("example")[Symbol.dispose]();
     * ```
     */
    [Symbol.dispose](): void;
    /**
     * Serializes without plaintext.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const text = new SecretString("example").toJSON();
     * ```
     */
    toJSON(): string;
    /**
     * Produces redacted text.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const text = new SecretString("example").toString();
     * ```
     */
    toString(): string;
    /**
     * Produces a diagnostic without plaintext.
     * @returns Length and disposal state.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const text = String(new SecretString("example"));
     * ```
     */
    [inspect](): string;
}
/** An in-memory encrypted value with byte and UTF-8 text access. */
export declare class ProtectedValue {
    private readonly value;
    /**
     * Protects a copy of bytes or UTF-8 encoded text.
     * @param value Plaintext bytes or text.
     * @param options Optional disposal callback.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const secret = new ProtectedValue("example");
     * ```
     */
    constructor(value: Uint8Array | string, options?: SecretOptions);
    /**
     * Protects a copy of byte input.
     * @param value Plaintext bytes.
     * @param options Optional disposal callback.
     * @returns Protected value.
     * @throws {TypeError} If random generation or cipher initialization fails.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const secret = ProtectedValue.fromBytes(new Uint8Array([1]));
     * ```
     */
    static fromBytes(value: Uint8Array, options?: SecretOptions): ProtectedValue;
    /**
     * Protects UTF-8 encoded text.
     * @param value Plaintext text.
     * @param options Optional disposal callback.
     * @returns Protected value.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const secret = ProtectedValue.fromText("example");
     * ```
     */
    static fromText(value: string, options?: SecretOptions): ProtectedValue;
    /**
     * Gets the byte length, including after disposal.
     * @returns Byte length.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const length = new ProtectedValue("example").length;
     * ```
     */
    get length(): number;
    /**
     * Reports whether this value has been disposed.
     * @returns Disposal state.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const disposed = new ProtectedValue("example").isDisposed;
     * ```
     */
    get isDisposed(): boolean;
    /**
     * Decrypts into a caller-owned buffer; wipe it after use.
     * @returns Plaintext bytes.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const bytes = new ProtectedValue("example").revealBytes();
     * bytes.fill(0);
     * ```
     */
    revealBytes(): Uint8Array;
    /**
     * Decodes plaintext as UTF-8; JavaScript strings cannot be wiped.
     * @returns Plaintext string.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed.
     * @throws {TypeError} If the plaintext is not valid UTF-8.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const text = new ProtectedValue("example").revealText();
     * ```
     */
    revealText(): string;
    /**
     * Calls a synchronous operation with bytes wiped on return or throw.
     * Do not retain the temporary bytes or use them asynchronously.
     * @param operation Operation on temporary plaintext.
     * @returns The callback result.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed; callback errors also propagate.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const n = new ProtectedValue("example").withRevealedBytes((b) => b.length);
     * ```
     */
    withRevealedBytes<T>(operation: (value: Uint8Array) => T): T;
    /**
     * Calls a synchronous operation with plaintext; temporary bytes are wiped, not strings.
     * @param operation Operation on plaintext text.
     * @returns The callback result.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed; callback errors also propagate.
     * @throws {TypeError} If the plaintext is not valid UTF-8.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const n = new ProtectedValue("example").withRevealedText((s) => s.length);
     * ```
     */
    withRevealedText<T>(operation: (value: string) => T): T;
    /**
     * Creates an independent clone without the original disposal callback.
     * @returns Independent clone.
     * @throws {KeePassError} `KEEPASS_INVALID` if disposed.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const copy = new ProtectedValue("example").clone();
     * ```
     */
    clone(): ProtectedValue;
    /**
     * Wipes stored buffers once and invokes the disposal callback.
     * Previously revealed copies are not wiped; callback errors propagate.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * new ProtectedValue("example").dispose();
     * ```
     */
    dispose(): void;
    /**
     * Disposes this value; callback errors propagate.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * new ProtectedValue("example")[Symbol.dispose]();
     * ```
     */
    [Symbol.dispose](): void;
    /**
     * Produces a diagnostic without plaintext.
     * @returns Length and disposal state.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const text = String(new ProtectedValue("example"));
     * ```
     */
    [inspect](): string;
    /**
     * Redacted serialization; use `revealBytes` for intentional access.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const text = new ProtectedValue("example").toJSON();
     * ```
     */
    toJSON(): string;
    /**
     * Produces redacted text.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const text = new ProtectedValue("example").toString();
     * ```
     */
    toString(): string;
}
export { SecretBytes as Secret };
export { ProtectedValue as SecretValue };
