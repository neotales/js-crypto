import { type Bytes, ChaCha20StreamCipher, wipeBytes } from "@neotales/crypto";
import { invalidArgument } from "./errors.ts";
import { utf8Decode, utf8Encode } from "./text.ts";

const inspect = Symbol.for("nodejs.util.inspect.custom");

/** Options for secret ownership. */
export interface SecretOptions {
  /** Called once after the stored buffers are wiped; exceptions propagate. */
  onDispose?: () => void;
}

/** An in-memory encrypted byte secret; dispose it when no longer needed. */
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

  /**
   * Gets the original byte length, including after disposal.
   * @returns Byte length.
   * @example
   * ```ts
   * import { SecretBytes } from "@neotales/keepass";
   * const length = new SecretBytes(new Uint8Array([1])).length;
   * ```
   */
  public get length(): number {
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
  public get isDisposed(): boolean {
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
  public withRevealed<T>(operation: (value: Uint8Array) => T): T {
    const value = this.reveal();
    try {
      return operation(value);
    } finally {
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
  public clone(): SecretBytes {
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
  public dispose(): void {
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
  public [Symbol.dispose](): void {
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
  public [inspect](): string {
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
  public toJSON(): string {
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
  public toString(): string {
    return "[REDACTED]";
  }
}

/** An in-memory encrypted UTF-8 string; JavaScript strings cannot be wiped. */
export class SecretString {
  private readonly bytes: SecretBytes;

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
  public constructor(value: string, options: SecretOptions = {}) {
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
  public get length(): number {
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
  public get isDisposed(): boolean {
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
  public reveal(): string {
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
  public withRevealed<T>(operation: (value: string) => T): T {
    return this.bytes.withRevealed((value) =>
      operation(utf8Decode(value, true))
    );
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
  public clone(): SecretString {
    // Clone via revealed bytes. utf8Decode transiently materializes a JS
    // string to seed the new SecretBytes; it is not retained by the clone.
    return this.bytes.withRevealed((value) =>
      new SecretString(utf8Decode(value, true))
    );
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
  public dispose(): void {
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
  public [Symbol.dispose](): void {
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
  public toJSON(): string {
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
  public toString(): string {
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
  public [inspect](): string {
    return `SecretString { length: ${this.length}, disposed: ${this.isDisposed} }`;
  }
}

/** An in-memory encrypted value with byte and UTF-8 text access. */
export class ProtectedValue {
  private readonly value: SecretBytes;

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
  public constructor(value: Uint8Array | string, options: SecretOptions = {}) {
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
  public static fromBytes(
    value: Uint8Array,
    options: SecretOptions = {},
  ): ProtectedValue {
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
  public static fromText(
    value: string,
    options: SecretOptions = {},
  ): ProtectedValue {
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
  public get length(): number {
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
  public get isDisposed(): boolean {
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
  public revealBytes(): Uint8Array {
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
  public revealText(): string {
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
  public withRevealedBytes<T>(operation: (value: Uint8Array) => T): T {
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
  public withRevealedText<T>(operation: (value: string) => T): T {
    return this.value.withRevealed((value) =>
      operation(utf8Decode(value, true))
    );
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
  public clone(): ProtectedValue {
    const cloned = Object.create(ProtectedValue.prototype) as ProtectedValue;
    (cloned as unknown as { value: SecretBytes }).value = this.value.clone();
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
  public dispose(): void {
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
  public [Symbol.dispose](): void {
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
  public [inspect](): string {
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
  public toJSON(): string {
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
  public toString(): string {
    return "[REDACTED]";
  }
}

export { SecretBytes as Secret };
export { ProtectedValue as SecretValue };
