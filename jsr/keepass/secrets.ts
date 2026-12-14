import { type Bytes, ChaCha20StreamCipher, wipeBytes } from "@neotales/crypto";
import { invalidArgument } from "./errors.ts";
import { utf8Decode, utf8Encode } from "./text.ts";

const inspect = Symbol.for("nodejs.util.inspect.custom");

export interface SecretOptions {
  onDispose?: () => void;
}

export class SecretBytes {
  private encrypted: Uint8Array;
  // `Bytes`, not `Uint8Array`: the key and nonce are always allocated here, so they are backed
  // by a plain ArrayBuffer, and `crypto.getRandomValues` is declared to reject a view that
  // might be backed by a SharedArrayBuffer.
  private key: Bytes;
  private nonce: Bytes;
  private plaintextLength: number;
  private disposed = false;
  private readonly onDispose: (() => void) | undefined;

  public constructor(plaintext: Uint8Array, options: SecretOptions = {}) {
    this.plaintextLength = plaintext.length;
    this.key = new Uint8Array(32);
    this.nonce = new Uint8Array(12);
    crypto.getRandomValues(this.key);
    crypto.getRandomValues(this.nonce);
    this.encrypted = Uint8Array.from(plaintext);
    const cipher = new ChaCha20StreamCipher(this.key, this.nonce);
    try {
      cipher.transform(this.encrypted);
    } finally {
      cipher.dispose();
    }
    this.onDispose = options.onDispose;
  }

  public get length(): number {
    return this.plaintextLength;
  }

  public get isDisposed(): boolean {
    return this.disposed;
  }

  public reveal(): Uint8Array {
    if (this.disposed) {
      throw invalidArgument("secret has been disposed");
    }
    const output = Uint8Array.from(this.encrypted);
    const cipher = new ChaCha20StreamCipher(this.key, this.nonce);
    try {
      cipher.transform(output);
    } finally {
      cipher.dispose();
    }
    return output;
  }

  public withRevealed<T>(operation: (value: Uint8Array) => T): T {
    const value = this.reveal();
    try {
      return operation(value);
    } finally {
      wipeBytes(value);
    }
  }

  public clone(): SecretBytes {
    // The clone is independently owned: it must not share `onDispose`, or
    // disposing both copies would fire the callback twice.
    return this.withRevealed((value) => new SecretBytes(value));
  }

  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    wipeBytes(this.encrypted, this.key, this.nonce);
    this.onDispose?.();
  }

  public [Symbol.dispose](): void { this.dispose(); }

  public [inspect](): string {
    return `SecretBytes { length: ${this.plaintextLength}, disposed: ${this.disposed} }`;
  }

  /** Redacted serialization: never emits secret bytes or plaintext. */
  public toJSON(): string {
    return "[REDACTED]";
  }

  public toString(): string {
    return "[REDACTED]";
  }
}

export class SecretString {
  private readonly bytes: SecretBytes;

  public constructor(value: string, options: SecretOptions = {}) {
    this.bytes = new SecretBytes(utf8Encode(value), options);
  }

  public get length(): number {
    return this.bytes.length;
  }

  public get isDisposed(): boolean {
    return this.bytes.isDisposed;
  }

  public reveal(): string {
    return this.bytes.withRevealed((value) => utf8Decode(value, true));
  }

  public withRevealed<T>(operation: (value: string) => T): T {
    return this.bytes.withRevealed((value) => operation(utf8Decode(value, true)));
  }

  public clone(): SecretString {
    // Clone via revealed bytes. utf8Decode transiently materializes a JS
    // string to seed the new SecretBytes; it is not retained by the clone.
    return this.bytes.withRevealed((value) => new SecretString(utf8Decode(value, true)));
  }

  public dispose(): void {
    this.bytes.dispose();
  }

  public [Symbol.dispose](): void { this.dispose(); }

  public toJSON(): string { return "[REDACTED]"; }
  public toString(): string { return "[REDACTED]"; }

  public [inspect](): string {
    return `SecretString { length: ${this.length}, disposed: ${this.isDisposed} }`;
  }
}

export class ProtectedValue {
  private readonly value: SecretBytes;

  public constructor(value: Uint8Array | string, options: SecretOptions = {}) {
    this.value = typeof value === "string"
      ? new SecretBytes(utf8Encode(value), options)
      : new SecretBytes(value, options);
  }

  public static fromBytes(
    value: Uint8Array,
    options: SecretOptions = {},
  ): ProtectedValue {
    return new ProtectedValue(value, options);
  }

  public static fromText(
    value: string,
    options: SecretOptions = {},
  ): ProtectedValue {
    return new ProtectedValue(value, options);
  }

  public get length(): number {
    return this.value.length;
  }

  public get isDisposed(): boolean {
    return this.value.isDisposed;
  }

  public revealBytes(): Uint8Array {
    return this.value.reveal();
  }

  public revealText(): string {
    return this.value.withRevealed((value) => utf8Decode(value, true));
  }

  public withRevealedBytes<T>(operation: (value: Uint8Array) => T): T {
    return this.value.withRevealed(operation);
  }

  public withRevealedText<T>(operation: (value: string) => T): T {
    return this.value.withRevealed((value) => operation(utf8Decode(value, true)));
  }

  public clone(): ProtectedValue {
    const cloned = Object.create(ProtectedValue.prototype) as ProtectedValue;
    (cloned as unknown as { value: SecretBytes }).value = this.value.clone();
    return cloned;
  }

  public dispose(): void {
    this.value.dispose();
  }

  public [Symbol.dispose](): void { this.dispose(); }

  public [inspect](): string {
    return `ProtectedValue { length: ${this.length}, disposed: ${this.isDisposed} }`;
  }

  /** Redacted serialization; use `revealBytes` for intentional access. */
  public toJSON(): string {
    return "[REDACTED]";
  }

  public toString(): string {
    return "[REDACTED]";
  }
}

export { SecretBytes as Secret };
export { ProtectedValue as SecretValue };
