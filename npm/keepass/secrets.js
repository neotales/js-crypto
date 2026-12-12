import { ChaCha20StreamCipher, wipeBytes } from "@neotales/crypto";
import { invalidArgument } from "./errors.js";
const inspect = Symbol.for("nodejs.util.inspect.custom");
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
    get length() {
        return this.plaintextLength;
    }
    get isDisposed() {
        return this.disposed;
    }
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
    withRevealed(operation) {
        const value = this.reveal();
        try {
            return operation(value);
        }
        finally {
            wipeBytes(value);
        }
    }
    clone() {
        return this.withRevealed((value) => new SecretBytes(value, { onDispose: this.onDispose }));
    }
    dispose() {
        if (this.disposed) {
            return;
        }
        this.disposed = true;
        wipeBytes(this.encrypted, this.key, this.nonce);
        this.onDispose?.();
    }
    [inspect]() {
        return `SecretBytes { length: ${this.plaintextLength}, disposed: ${this.disposed} }`;
    }
    /** Returns a diagnostic summary without serializing encrypted storage bytes. */
    toJSON() {
        return this[inspect]();
    }
}
export class SecretString {
    bytes;
    constructor(value, options = {}) {
        this.bytes = new SecretBytes(new TextEncoder().encode(value), options);
    }
    get length() {
        return this.bytes.length;
    }
    get isDisposed() {
        return this.bytes.isDisposed;
    }
    reveal() {
        return this.bytes.withRevealed((value) => new TextDecoder("utf-8", { fatal: true }).decode(value));
    }
    withRevealed(operation) {
        return this.bytes.withRevealed((value) => operation(new TextDecoder("utf-8", { fatal: true }).decode(value)));
    }
    clone() {
        return new SecretString(this.reveal());
    }
    dispose() {
        this.bytes.dispose();
    }
    [inspect]() {
        return `SecretString { length: ${this.length}, disposed: ${this.isDisposed} }`;
    }
}
export class ProtectedValue {
    value;
    constructor(value, options = {}) {
        this.value = typeof value === "string"
            ? new SecretBytes(new TextEncoder().encode(value), options)
            : new SecretBytes(value, options);
    }
    static fromBytes(value, options = {}) {
        return new ProtectedValue(value, options);
    }
    static fromText(value, options = {}) {
        return new ProtectedValue(value, options);
    }
    get length() {
        return this.value.length;
    }
    get isDisposed() {
        return this.value.isDisposed;
    }
    revealBytes() {
        return this.value.reveal();
    }
    revealText() {
        return this.value.withRevealed((value) => new TextDecoder("utf-8", { fatal: true }).decode(value));
    }
    withRevealedBytes(operation) {
        return this.value.withRevealed(operation);
    }
    withRevealedText(operation) {
        return this.value.withRevealed((value) => operation(new TextDecoder("utf-8", { fatal: true }).decode(value)));
    }
    clone() {
        return this.value.withRevealed((value) => new ProtectedValue(value));
    }
    dispose() {
        this.value.dispose();
    }
    [inspect]() {
        return `ProtectedValue { length: ${this.length}, disposed: ${this.isDisposed} }`;
    }
    /** Returns a diagnostic summary; use `revealBytes` for intentional access. */
    toJSON() {
        return this[inspect]();
    }
}
export { SecretBytes as Secret };
export { ProtectedValue as SecretValue };
