import { ChaCha20StreamCipher, wipeBytes } from "@neotales/crypto";
import { invalidArgument } from "./errors.js";
import { utf8Decode, utf8Encode } from "./text.js";
const inspect = Symbol.for("nodejs.util.inspect.custom");
/** An in-memory encrypted byte secret; dispose it when no longer needed. */
export class SecretBytes {
    encrypted;
    // `Bytes`, not `Uint8Array`: the key and nonce are always allocated here, so they are backed
    // by a plain ArrayBuffer, and `crypto.getRandomValues` is declared to reject a view that
    // might be backed by a SharedArrayBuffer.
    key;
    nonce;
    plaintextLength;
    disposed = false;
    onDispose;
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
    constructor(plaintext, options = {}) {
        this.plaintextLength = plaintext.length;
        this.key = new Uint8Array(32);
        this.nonce = new Uint8Array(12);
        crypto.getRandomValues(this.key);
        crypto.getRandomValues(this.nonce);
        this.encrypted = Uint8Array.from(plaintext);
        const cipher = new ChaCha20StreamCipher(this.key, this.nonce);
        try {
            cipher.transform(this.encrypted);
        }
        finally {
            cipher.dispose();
        }
        this.onDispose = options.onDispose;
    }
    /**
     * Gets the original byte length, including after disposal.
     * @returns Byte length.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const length = new SecretBytes(new Uint8Array([1])).length;
     * ```
     */
    get length() {
        return this.plaintextLength;
    }
    /**
     * Reports whether this secret has been disposed.
     * @returns Disposal state.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const disposed = new SecretBytes(new Uint8Array([1])).isDisposed;
     * ```
     */
    get isDisposed() {
        return this.disposed;
    }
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
    reveal() {
        if (this.disposed) {
            throw invalidArgument("secret has been disposed");
        }
        const output = Uint8Array.from(this.encrypted);
        const cipher = new ChaCha20StreamCipher(this.key, this.nonce);
        try {
            cipher.transform(output);
        }
        finally {
            cipher.dispose();
        }
        return output;
    }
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
    withRevealed(operation) {
        const value = this.reveal();
        try {
            return operation(value);
        }
        finally {
            wipeBytes(value);
        }
    }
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
    clone() {
        // The clone is independently owned: it must not share `onDispose`, or
        // disposing both copies would fire the callback twice.
        return this.withRevealed((value) => new SecretBytes(value));
    }
    /**
     * Wipes ciphertext, key and nonce once and invokes the disposal callback.
     * Previously revealed copies are not wiped. Callback errors propagate.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * new SecretBytes(new Uint8Array([1])).dispose();
     * ```
     */
    dispose() {
        if (this.disposed) {
            return;
        }
        this.disposed = true;
        wipeBytes(this.encrypted, this.key, this.nonce);
        this.onDispose?.();
    }
    /**
     * Disposes this secret; callback errors propagate.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * new SecretBytes(new Uint8Array([1]))[Symbol.dispose]();
     * ```
     */
    [Symbol.dispose]() {
        this.dispose();
    }
    /**
     * Produces a diagnostic without plaintext.
     * @returns Length and disposal state.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const text = String(new SecretBytes(new Uint8Array([1])));
     * ```
     */
    [inspect]() {
        return `SecretBytes { length: ${this.plaintextLength}, disposed: ${this.disposed} }`;
    }
    /**
     * Redacted serialization: never emits secret bytes or plaintext.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const text = new SecretBytes(new Uint8Array([1])).toJSON();
     * ```
     */
    toJSON() {
        return "[REDACTED]";
    }
    /**
     * Produces redacted text.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretBytes } from "@neotales/keepass";
     * const text = new SecretBytes(new Uint8Array([1])).toString();
     * ```
     */
    toString() {
        return "[REDACTED]";
    }
}
/** An in-memory encrypted UTF-8 string; JavaScript strings cannot be wiped. */
export class SecretString {
    bytes;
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
    constructor(value, options = {}) {
        this.bytes = new SecretBytes(utf8Encode(value), options);
    }
    /**
     * Gets the UTF-8 byte length, including after disposal.
     * @returns Byte length.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const length = new SecretString("example").length;
     * ```
     */
    get length() {
        return this.bytes.length;
    }
    /**
     * Reports whether this secret has been disposed.
     * @returns Disposal state.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const disposed = new SecretString("example").isDisposed;
     * ```
     */
    get isDisposed() {
        return this.bytes.isDisposed;
    }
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
    reveal() {
        return this.bytes.withRevealed((value) => utf8Decode(value, true));
    }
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
    withRevealed(operation) {
        return this.bytes.withRevealed((value) => operation(utf8Decode(value, true)));
    }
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
    clone() {
        // Clone via revealed bytes. utf8Decode transiently materializes a JS
        // string to seed the new SecretBytes; it is not retained by the clone.
        return this.bytes.withRevealed((value) => new SecretString(utf8Decode(value, true)));
    }
    /**
     * Wipes stored buffers once and invokes the disposal callback.
     * Revealed strings cannot be wiped; callback errors propagate.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * new SecretString("example").dispose();
     * ```
     */
    dispose() {
        this.bytes.dispose();
    }
    /**
     * Disposes this secret; callback errors propagate.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * new SecretString("example")[Symbol.dispose]();
     * ```
     */
    [Symbol.dispose]() {
        this.dispose();
    }
    /**
     * Serializes without plaintext.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const text = new SecretString("example").toJSON();
     * ```
     */
    toJSON() {
        return "[REDACTED]";
    }
    /**
     * Produces redacted text.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const text = new SecretString("example").toString();
     * ```
     */
    toString() {
        return "[REDACTED]";
    }
    /**
     * Produces a diagnostic without plaintext.
     * @returns Length and disposal state.
     * @example
     * ```ts
     * import { SecretString } from "@neotales/keepass";
     * const text = String(new SecretString("example"));
     * ```
     */
    [inspect]() {
        return `SecretString { length: ${this.length}, disposed: ${this.isDisposed} }`;
    }
}
/** An in-memory encrypted value with byte and UTF-8 text access. */
export class ProtectedValue {
    value;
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
    constructor(value, options = {}) {
        this.value = typeof value === "string"
            ? new SecretBytes(utf8Encode(value), options)
            : new SecretBytes(value, options);
    }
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
    static fromBytes(value, options = {}) {
        return new ProtectedValue(value, options);
    }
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
    static fromText(value, options = {}) {
        return new ProtectedValue(value, options);
    }
    /**
     * Gets the byte length, including after disposal.
     * @returns Byte length.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const length = new ProtectedValue("example").length;
     * ```
     */
    get length() {
        return this.value.length;
    }
    /**
     * Reports whether this value has been disposed.
     * @returns Disposal state.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const disposed = new ProtectedValue("example").isDisposed;
     * ```
     */
    get isDisposed() {
        return this.value.isDisposed;
    }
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
    revealBytes() {
        return this.value.reveal();
    }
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
    revealText() {
        return this.value.withRevealed((value) => utf8Decode(value, true));
    }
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
    withRevealedBytes(operation) {
        return this.value.withRevealed(operation);
    }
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
    withRevealedText(operation) {
        return this.value.withRevealed((value) => operation(utf8Decode(value, true)));
    }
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
    clone() {
        const cloned = Object.create(ProtectedValue.prototype);
        cloned.value = this.value.clone();
        return cloned;
    }
    /**
     * Wipes stored buffers once and invokes the disposal callback.
     * Previously revealed copies are not wiped; callback errors propagate.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * new ProtectedValue("example").dispose();
     * ```
     */
    dispose() {
        this.value.dispose();
    }
    /**
     * Disposes this value; callback errors propagate.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * new ProtectedValue("example")[Symbol.dispose]();
     * ```
     */
    [Symbol.dispose]() {
        this.dispose();
    }
    /**
     * Produces a diagnostic without plaintext.
     * @returns Length and disposal state.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const text = String(new ProtectedValue("example"));
     * ```
     */
    [inspect]() {
        return `ProtectedValue { length: ${this.length}, disposed: ${this.isDisposed} }`;
    }
    /**
     * Redacted serialization; use `revealBytes` for intentional access.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const text = new ProtectedValue("example").toJSON();
     * ```
     */
    toJSON() {
        return "[REDACTED]";
    }
    /**
     * Produces redacted text.
     * @returns The redaction marker.
     * @example
     * ```ts
     * import { ProtectedValue } from "@neotales/keepass";
     * const text = new ProtectedValue("example").toString();
     * ```
     */
    toString() {
        return "[REDACTED]";
    }
}
export { SecretBytes as Secret };
export { ProtectedValue as SecretValue };
