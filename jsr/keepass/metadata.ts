import { KeePassColor, KeePassUuid } from "./primitives.ts";
import { invalidArgument } from "./errors.ts";
import { ProtectedValue } from "./secrets.ts";

const inspect = Symbol.for("nodejs.util.inspect.custom");

/** Ordered custom key-value data attached to a KeePass object. */
export class CustomData {
  /** Custom entries and their optional last modification times in seconds since year 1. */
  public readonly items: Array<
    {
      /** Custom data key. */
      key: string;
      /** Custom data value. */
      value: string;
      /** Last modification time in seconds since year 1, if recorded. */
      lastModification?: number;
    }
  > = [];

  /**
   * Sets a custom value, replacing an existing value with the same key.
   *
   * @param key Custom data key.
   * @param value Custom data value.
   * @param lastModification Optional last modification time in seconds since year 1.
   * @example
   * ```ts
   * import { CustomData } from "@neotales/keepass";
   * const data = new CustomData();
   * data.set("source", "example");
   * ```
   */
  public set(key: string, value: string, lastModification?: number): void {
    const existing = this.items.find((item) => item.key === key);
    if (existing === undefined) {
      this.items.push({ key, value, lastModification });
    } else {
      existing.value = value;
      existing.lastModification = lastModification;
    }
  }

  /**
   * Looks up a custom value by key.
   *
   * @param key Custom data key.
   * @returns The value, or undefined when the key is absent.
   * @example
   * ```ts
   * import { CustomData } from "@neotales/keepass";
   * const value = new CustomData().get("source");
   * ```
   */
  public get(key: string): string | undefined {
    return this.items.find((item) => item.key === key)?.value;
  }

  /**
   * Copies this collection and its entries.
   *
   * @returns An independent custom data collection.
   * @example
   * ```ts
   * import { CustomData } from "@neotales/keepass";
   * const copy = new CustomData().clone();
   * ```
   */
  public clone(): CustomData {
    const result = new CustomData();
    for (const item of this.items) {
      result.items.push({ ...item });
    }
    return result;
  }
}

/** Usage information and timestamps measured in seconds since year 1. */
export interface KeePassTimes {
  /** Creation time. */
  created: number;
  /** Last modification time. */
  modified: number;
  /** Last access time. */
  accessed: number;
  /** Expiration time. */
  expires: number;
  /** Whether the expiration time is active. */
  expiresEnabled: boolean;
  /** Number of uses recorded for the object. */
  usageCount: number;
  /** Last location change time. */
  locationChanged: number;
}

/**
 * Creates zero-initialized KeePass timestamps and usage information.
 *
 * @returns A new set of default times.
 * @example
 * ```ts
 * import { Entry } from "@neotales/keepass";
 * const times = new Entry("example").times;
 * ```
 */
export function defaultTimes(): KeePassTimes {
  return {
    created: 0,
    modified: 0,
    accessed: 0,
    expires: 0,
    expiresEnabled: false,
    usageCount: 0,
    locationChanged: 0,
  };
}

/** A window selector and its associated auto-type sequence. */
export interface AutoTypeAssociation {
  /** Window selector. */
  window: string;
  /** Keystroke sequence for the window. */
  keystrokes: string;
}

/** Auto-type configuration for an entry. */
export interface AutoType {
  /** Whether auto-type is enabled, if specified. */
  enabled?: boolean;
  /** Whether auto-type obfuscation is enabled, if specified. */
  obfuscated?: boolean;
  /** Default keystroke sequence. */
  defaultSequence: string;
  /** Window-specific sequences. */
  associations: AutoTypeAssociation[];
}

/** A named entry field with a protected value and separate XML protection flags. */
export class Field {
  /** Case-sensitive field key. */
  public key: string;
  /** Value owned and disposed by this field. */
  public value: ProtectedValue;
  /** Whether the value is marked protected in the serialized document. */
  public protectedValue: boolean;
  /** Whether the serialized value asks KeePass to protect it in memory. */
  public protectInMemory: boolean;
  /**
   * Creates a field that owns the supplied value.
   *
   * @param key Case-sensitive field key.
   * @param value Value to transfer to the field.
   * @param protectedValue Serialized protection flag; defaults to `false`.
   * @param protectInMemory Serialized in-memory protection flag; defaults to `false`.
   * @example
   * ```ts
   * import { Field, ProtectedValue } from "@neotales/keepass";
   * using field = new Field("Title", ProtectedValue.fromText("Mail"));
   * ```
   */
  public constructor(
    key: string,
    value: ProtectedValue,
    protectedValue: boolean = false,
    protectInMemory: boolean = false,
  ) {
    this.key = key;
    this.value = value;
    this.protectedValue = protectedValue;
    this.protectInMemory = protectInMemory;
  }

  /**
   * Copies the field and its protection flags.
   *
   * @returns A field with an independently owned value.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the value is disposed.
   * @example
   * ```ts
   * import { Field, ProtectedValue } from "@neotales/keepass";
   * using field = new Field("Title", ProtectedValue.fromText("Mail"));
   * using copy = field.clone();
   * ```
   */
  public clone(): Field {
    return new Field(
      this.key,
      this.value.clone(),
      this.protectedValue,
      this.protectInMemory,
    );
  }

  /**
   * Wipes the owned value.
   *
   * @throws {unknown} Propagates any error from the value's disposal callback.
   * @example
   * ```ts
   * import { Field, ProtectedValue } from "@neotales/keepass";
   * new Field("Title", ProtectedValue.fromText("Mail")).dispose();
   * ```
   */
  public dispose(): void {
    this.value.dispose();
  }

  /**
   * Wipes the owned value when the field leaves a `using` scope.
   *
   * @throws {unknown} Propagates any error from the value's disposal callback.
   * @example
   * ```ts
   * import { Field, ProtectedValue } from "@neotales/keepass";
   * using field = new Field("Title", ProtectedValue.fromText("Mail"));
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }
  /**
   * Redacts the field during JSON serialization.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { Field, ProtectedValue } from "@neotales/keepass";
   * using field = new Field("Title", ProtectedValue.fromText("Mail"));
   * JSON.stringify(field);
   * ```
   */
  public toJSON(): string {
    return "[REDACTED]";
  }
  /**
   * Redacts the field during string conversion.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { Field, ProtectedValue } from "@neotales/keepass";
   * using field = new Field("Title", ProtectedValue.fromText("Mail"));
   * String(field);
   * ```
   */
  public toString(): string {
    return "[REDACTED]";
  }

  /**
   * Describes the field without revealing its value.
   *
   * @returns The key, value byte length, and serialized protection flag.
   * @example
   * ```ts
   * import { Field, ProtectedValue } from "@neotales/keepass";
   * using field = new Field("Title", ProtectedValue.fromText("Mail"));
   * Reflect.get(field, Symbol.for("nodejs.util.inspect.custom")).call(field);
   * ```
   */
  public [inspect](): string {
    return `Field { key: ${this.key}, length: ${this.value.length}, protected: ${this.protectedValue} }`;
  }
}

/** An attachment pool record with protected storage and a serialization flag. */
export class BinaryRecord {
  /** Value owned and disposed by this record. */
  public readonly value: ProtectedValue;
  /** Whether the record is marked protected in the serialized database. */
  public readonly protectedValue: boolean;
  /**
   * Creates a record that owns the supplied value.
   *
   * @param value Binary value to transfer to the record.
   * @param protectedValue Whether to mark the record protected in the serialized database.
   * @example
   * ```ts
   * import { BinaryPool, ProtectedValue } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * const record = pool.get(pool.add(ProtectedValue.fromBytes(Uint8Array.of(1)), true))!;
   * ```
   */
  public constructor(
    value: ProtectedValue,
    protectedValue: boolean,
  ) {
    this.value = value;
    this.protectedValue = protectedValue;
  }

  /**
   * Reveals a copy of the attachment bytes.
   *
   * @returns Plaintext bytes that the caller should wipe after use.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the value is disposed.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * const bytes = pool.get(pool.add(Uint8Array.of(1), true))!.revealBytes();
   * bytes.fill(0);
   * ```
   */
  public revealBytes(): Uint8Array {
    return this.value.revealBytes();
  }

  /**
   * Copies the record and its protection flag.
   *
   * @returns A record with an independently owned value.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the value is disposed.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * using copy = pool.get(pool.add(Uint8Array.of(1), true))!.clone();
   * ```
   */
  public clone(): BinaryRecord {
    return new BinaryRecord(this.value.clone(), this.protectedValue);
  }

  /**
   * Wipes the owned attachment value.
   *
   * @throws {unknown} Propagates any error from the value's disposal callback.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * pool.get(pool.add(Uint8Array.of(1), true))!.dispose();
   * ```
   */
  public dispose(): void {
    this.value.dispose();
  }

  /**
   * Wipes the owned attachment value when the record leaves a `using` scope.
   *
   * @throws {unknown} Propagates any error from the value's disposal callback.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * using record = pool.get(pool.add(Uint8Array.of(1), true))!;
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }
  /**
   * Redacts the record during JSON serialization.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * JSON.stringify(pool.get(pool.add(Uint8Array.of(1), true)));
   * ```
   */
  public toJSON(): string {
    return "[REDACTED]";
  }
  /**
   * Redacts the record during string conversion.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * String(pool.get(pool.add(Uint8Array.of(1), true)));
   * ```
   */
  public toString(): string {
    return "[REDACTED]";
  }

  /**
   * Describes the record without revealing its bytes.
   *
   * @returns The byte length and serialized protection flag.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * const record = pool.get(pool.add(Uint8Array.of(1), true))!;
   * Reflect.get(record, Symbol.for("nodejs.util.inspect.custom")).call(record);
   * ```
   */
  public [inspect](): string {
    return `BinaryRecord { length: ${this.value.length}, protected: ${this.protectedValue} }`;
  }
}

/** Owns the indexed binary records referenced by entry attachments. */
export class BinaryPool {
  private readonly recordsValue: BinaryRecord[] = [];
  private disposed = false;

  /**
   * Exposes the live record list as a read-only view.
   *
   * @returns Records in reference order; the list is emptied on disposal.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * const records = pool.records;
   * ```
   */
  public get records(): readonly BinaryRecord[] {
    return this.recordsValue;
  }

  /**
   * Counts the records in the pool.
   *
   * @returns The number of records.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * const count = new BinaryPool().length;
   * ```
   */
  public get length(): number {
    return this.recordsValue.length;
  }

  /**
   * Indicates whether disposal has started.
   *
   * @returns `true` once the pool no longer accepts new records.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * const disposed = new BinaryPool().isDisposed;
   * ```
   */
  public get isDisposed(): boolean {
    return this.disposed;
  }

  /**
   * Appends a binary record without deduplicating it.
   *
   * @param data Bytes to copy or a protected value to transfer to the pool.
   * @param protectedValue Whether to mark the record protected in the serialized database.
   * @returns The new record's zero-based reference.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the pool is disposed.
   * @throws {TypeError} If the input byte view has a detached buffer.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * const reference = pool.add(Uint8Array.of(1), true);
   * ```
   */
  public add(
    data: Uint8Array | ProtectedValue,
    protectedValue: boolean,
  ): number {
    if (this.disposed) {
      throw invalidArgument("binary pool is disposed");
    }
    const value = data instanceof ProtectedValue
      ? data
      : ProtectedValue.fromBytes(data);
    this.recordsValue.push(new BinaryRecord(value, protectedValue));
    return this.recordsValue.length - 1;
  }

  /**
   * Looks up a pool-owned record by reference.
   *
   * @param reference Zero-based pool index.
   * @returns The record, or `undefined` if no record exists at that index.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * const record = pool.get(pool.add(Uint8Array.of(1), true));
   * ```
   */
  public get(reference: number): BinaryRecord | undefined {
    return this.recordsValue[reference];
  }

  /**
   * Searches for the first record matching both the bytes and the protection flag.
   *
   * @param data Plaintext bytes to match.
   * @param protectedValue Serialized protection flag to match.
   * @returns The matching zero-based reference, or `undefined` if none matches.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if a disposed value must be compared.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * pool.add(Uint8Array.of(1), true);
   * const reference = pool.find(Uint8Array.of(1), true);
   * ```
   */
  public find(data: Uint8Array, protectedValue: boolean): number | undefined {
    for (let index = 0; index < this.recordsValue.length; index++) {
      const record = this.recordsValue[index];
      if (record.protectedValue !== protectedValue) continue;
      // Compare inside withRevealedBytes so the revealed copy is wiped immediately.
      const matches = record.value.withRevealedBytes((bytes) =>
        equal(bytes, data)
      );
      if (matches) return index;
    }
    return undefined;
  }

  /**
   * Copies the records in reference order.
   *
   * @returns A new active pool with independently owned records.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if a record's value is disposed.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * using copy = pool.clone();
   * ```
   */
  public clone(): BinaryPool {
    const result = new BinaryPool();
    for (const record of this.recordsValue) {
      result.recordsValue.push(record.clone());
    }
    return result;
  }

  /**
   * Marks the pool disposed, wipes its records, and clears the list.
   *
   * @throws {unknown} Propagates a value's disposal callback failure before cleanup completes.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * new BinaryPool().dispose();
   * ```
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    for (const record of this.recordsValue) {
      record.dispose();
    }
    this.recordsValue.length = 0;
  }

  /**
   * Disposes the pool when it leaves a `using` scope.
   *
   * @throws {unknown} Propagates a value's disposal callback failure before cleanup completes.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * using pool = new BinaryPool();
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }
  /**
   * Redacts the pool during JSON serialization.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * JSON.stringify(new BinaryPool());
   * ```
   */
  public toJSON(): string {
    return "[REDACTED]";
  }
  /**
   * Redacts the pool during string conversion.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * String(new BinaryPool());
   * ```
   */
  public toString(): string {
    return "[REDACTED]";
  }

  /**
   * Describes pool state without revealing records.
   *
   * @returns The record count and disposal state.
   * @example
   * ```ts
   * import { BinaryPool } from "@neotales/keepass";
   * const pool = new BinaryPool();
   * Reflect.get(pool, Symbol.for("nodejs.util.inspect.custom")).call(pool);
   * ```
   */
  public [inspect](): string {
    return `BinaryPool { records: ${this.recordsValue.length}, disposed: ${this.disposed} }`;
  }
}

/** A named reference to a record in the database's binary pool. */
export interface Attachment {
  /** Attachment name as shown on the entry. */
  name: string;
  /** Zero-based index of the binary record in the database's pool. */
  reference: number;
}

/** A mutable KeePass entry with fields, attachments, and history. */
export class Entry {
  /** Stable identifier for this entry. */
  public id: KeePassUuid;
  private titleValue: string;
  private usernameValue = "";
  private urlValue = "";
  /** URL override stored separately from the standard URL field. */
  public overrideUrl = "";
  private notesValue = "";
  private passwordValue: ProtectedValue;
  /** Built-in icon identifier; defaults to `48`. */
  public iconId = 48;
  /** Custom icon UUID, or the zero UUID when unset. */
  public customIconId: KeePassUuid = KeePassUuid.ZERO;
  /** Foreground color override, if set. */
  public foregroundColor: KeePassColor = new KeePassColor();
  /** Background color override, if set. */
  public backgroundColor: KeePassColor = new KeePassColor();
  /** Password quality-check setting, or `undefined` when unspecified. */
  public qualityCheck: boolean | undefined;
  /** Previous parent group UUID, or the zero UUID when unset. */
  public previousParentGroupId: KeePassUuid = KeePassUuid.ZERO;
  /** Entry tags in document order. */
  public tags: string[] = [];
  /** Entry timestamps and usage information. */
  public times: KeePassTimes = defaultTimes();
  /** Owned fields; use the editing methods to keep standard field projections in sync. */
  public readonly fields: Field[] = [];
  /** Named references to attachment records in the database's binary pool. */
  public readonly attachments: Attachment[] = [];
  /** Default and window-specific auto-type behavior. */
  public autoType: AutoType = { defaultSequence: "", associations: [] };
  /** Custom metadata attached to this entry. */
  public customData: CustomData = new CustomData();
  /** Owned history snapshots in document order. */
  public readonly history: Entry[] = [];

  /**
   * Creates an entry with a title and an empty password.
   *
   * @param title Initial entry title.
   * @param id Entry UUID; defaults to a freshly generated UUID.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * ```
   */
  public constructor(title: string, id: KeePassUuid = freshUuid()) {
    this.titleValue = title;
    this.id = id;
    this.passwordValue = ProtectedValue.fromText("");
  }

  /**
   * Reads the live title used by path lookup.
   *
   * @returns The entry title.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * const title = entry.title;
   * ```
   */
  public get title(): string {
    return this.titleValue;
  }
  /**
   * Updates the title and any existing `Title` field.
   *
   * @param value New title.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.title = "Work mail";
   * ```
   */
  public set title(value: string) {
    this.setTextProjection("Title", value);
  }
  /**
   * Reads the live username.
   *
   * @returns The username, or an empty string if unset.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * const username = entry.username;
   * ```
   */
  public get username(): string {
    return this.usernameValue;
  }
  /**
   * Updates the username and any existing `UserName` field.
   *
   * @param value New username.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.username = "alex";
   * ```
   */
  public set username(value: string) {
    this.setTextProjection("UserName", value);
  }
  /**
   * Reads the live standard URL, not the override URL.
   *
   * @returns The URL, or an empty string if unset.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * const url = entry.url;
   * ```
   */
  public get url(): string {
    return this.urlValue;
  }
  /**
   * Updates the standard URL and any existing `URL` field.
   *
   * @param value New URL, stored as text without URL validation.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.url = "https://example.com";
   * ```
   */
  public set url(value: string) {
    this.setTextProjection("URL", value);
  }
  /**
   * Reads the live entry notes.
   *
   * @returns The notes, or an empty string if unset.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * const notes = entry.notes;
   * ```
   */
  public get notes(): string {
    return this.notesValue;
  }
  /**
   * Updates the entry notes and any existing `Notes` field.
   *
   * @param value New notes.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.notes = "Work account";
   * ```
   */
  public set notes(value: string) {
    this.setTextProjection("Notes", value);
  }
  /**
   * Reads the entry-owned password value without revealing it.
   *
   * @returns A borrowed protected value that the caller must not dispose.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * const length = entry.password.length;
   * ```
   */
  public get password(): ProtectedValue {
    return this.passwordValue;
  }
  /**
   * Updates the password and any existing `Password` field with separate copies.
   *
   * @param value New password value; the caller retains ownership.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the supplied value is disposed.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry, ProtectedValue } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * using password = ProtectedValue.fromText("example");
   * entry.password = password;
   * ```
   */
  public set password(value: ProtectedValue) {
    this.setPassword(value);
  }

  /**
   * Updates any existing `Title` field and immediately refreshes path lookup.
   *
   * @param value New title.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.setTitle("Work mail");
   * ```
   */
  public setTitle(value: string): void {
    this.title = value;
  }
  /**
   * Updates the live username and any existing `UserName` field.
   *
   * @param value New username.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.setUsername("alex");
   * ```
   */
  public setUsername(value: string): void {
    this.username = value;
  }
  /**
   * Updates the live URL and any existing `URL` field without changing the override.
   *
   * @param value New URL, stored as text without URL validation.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.setUrl("https://example.com");
   * ```
   */
  public setUrl(value: string): void {
    this.url = value;
  }
  /**
   * Updates the live notes and any existing `Notes` field.
   *
   * @param value New notes.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the existing field value is disposed.
   * @throws {TypeError} If the field value cannot be decoded as UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.setNotes("Work account");
   * ```
   */
  public setNotes(value: string): void {
    this.notes = value;
  }

  /**
   * Updates any existing `Password` field and the live projection with independent
   * copies. Existing field protection flags are retained and the input remains
   * caller-owned.
   *
   * @param value New password value to copy.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if the supplied value is disposed.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry, ProtectedValue } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * using password = ProtectedValue.fromText("example");
   * entry.setPassword(password);
   * ```
   */
  public setPassword(value: ProtectedValue): void {
    const field = this.fields.find((item) => item.key === "Password");
    const projection = value.clone();
    if (field !== undefined) {
      const replacement = value.clone();
      const index = this.fields.indexOf(field);
      this.fields[index] = new Field(
        "Password",
        replacement,
        field.protectedValue,
        field.protectInMemory,
      );
      field.dispose();
    }
    this.passwordValue.dispose();
    this.passwordValue = projection;
  }

  /** Synchronizes a standard text field, if present, with its live projection. */
  private setTextProjection(key: string, value: string): void {
    const field = this.fields.find((item) => item.key === key);
    if (field !== undefined && field.value.revealText() !== value) {
      this.setField(
        new Field(
          key,
          ProtectedValue.fromText(value),
          field.protectedValue,
          field.protectInMemory,
        ),
      );
    }
    if (key === "Title") this.titleValue = value;
    else if (key === "UserName") this.usernameValue = value;
    else if (key === "URL") this.urlValue = value;
    else this.notesValue = value;
  }

  /**
   * Finds the first explicit field with the given key.
   *
   * @param key Case-sensitive field key.
   * @returns A borrowed field, or `undefined` if no explicit field matches.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * const field = entry.field("Title");
   * ```
   */
  public field(key: string): Field | undefined {
    return this.fields.find((field) => field.key === key);
  }

  /**
   * Takes ownership of `field`, replacing any field with the same key. Known
   * string fields immediately update their live projection; password projection
   * receives an independent value copy. Replacing an existing field disposes
   * the previous field value.
   *
   * @param field Field to transfer; the entry clones it if the value is already shared.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if a disposed value must be read or copied.
   * @throws {TypeError} If a standard text field does not contain valid UTF-8.
   * @throws {unknown} Propagates a replaced value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry, Field, ProtectedValue } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.setField(new Field("Title", ProtectedValue.fromText("Work mail")));
   * ```
   */
  public setField(field: Field): void {
    const index = this.fields.findIndex((existing) =>
      existing.key === field.key
    );
    const previous = index < 0 ? undefined : this.fields[index];
    if (previous === field) return;
    const replacement =
      this.fields.some((existing) =>
          existing !== previous && existing.value === field.value
        ) || previous?.value === field.value
        ? field.clone()
        : field;
    let projection: ProtectedValue | undefined;
    if (field.key === "Password") projection = replacement.value.clone();
    const projectedText = field.key === "Title" || field.key === "UserName" ||
        field.key === "URL" || field.key === "Notes"
      ? replacement.value.revealText()
      : undefined;
    if (index < 0) {
      this.fields.push(replacement);
    } else {
      this.fields[index] = replacement;
      previous!.dispose();
    }
    if (projectedText !== undefined) {
      if (field.key === "Title") this.titleValue = projectedText;
      else if (field.key === "UserName") this.usernameValue = projectedText;
      else if (field.key === "URL") this.urlValue = projectedText;
      else this.notesValue = projectedText;
    } else if (projection !== undefined) {
      this.passwordValue.dispose();
      this.passwordValue = projection;
    }
  }

  /**
   * Removes and disposes a field. Removing a standard field also clears its
   * projection so a later serializer fallback cannot restore the removed value.
   *
   * @param key Case-sensitive field key.
   * @returns `true` if a field was removed, or `false` if none matched.
   * @throws {unknown} Propagates the removed value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * const removed = entry.removeField("Notes");
   * ```
   */
  public removeField(key: string): boolean {
    const index = this.fields.findIndex((field) => field.key === key);
    if (index < 0) {
      return false;
    }
    this.fields[index].dispose();
    this.fields.splice(index, 1);
    if (key === "Title") this.titleValue = "";
    else if (key === "UserName") this.usernameValue = "";
    else if (key === "URL") this.urlValue = "";
    else if (key === "Notes") this.notesValue = "";
    else if (key === "Password") {
      this.passwordValue.dispose();
      this.passwordValue = ProtectedValue.fromText("");
    }
    return true;
  }

  /**
   * Disposes the history snapshots and empties the history list.
   *
   * @throws {unknown} Propagates any history value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * entry.history.push(entry.clone());
   * entry.clearHistory();
   * ```
   */
  public clearHistory(): void {
    disposeEntries(this.history);
    this.history.length = 0;
  }

  /**
   * Copies the entry, retaining its UUID and binary references.
   *
   * @returns An entry with independent protected values, fields, and history snapshots.
   * @throws {KeePassError} With code `KEEPASS_INVALID` if any copied value is disposed or the
   * history has cycles, shared entries, or snapshots more than 256 links from this entry.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * using copy = entry.clone();
   * ```
   */
  public clone(): Entry {
    validateEntryTree(this);
    const result = new Entry(this.title, this.id);
    result.username = this.username;
    result.url = this.url;
    result.overrideUrl = this.overrideUrl;
    result.notes = this.notes;
    result.password = this.password;
    result.iconId = this.iconId;
    result.customIconId = this.customIconId;
    result.foregroundColor = this.foregroundColor;
    result.backgroundColor = this.backgroundColor;
    result.qualityCheck = this.qualityCheck;
    result.previousParentGroupId = this.previousParentGroupId;
    result.tags = [...this.tags];
    result.times = { ...this.times };
    for (const field of this.fields) {
      result.fields.push(field.clone());
    }
    for (const attachment of this.attachments) {
      result.attachments.push({ ...attachment });
    }
    result.autoType = {
      ...this.autoType,
      associations: this.autoType.associations.map((association) => ({
        ...association,
      })),
    };
    result.customData = this.customData.clone();
    for (const history of this.history) {
      result.history.push(history.clone());
    }
    return result;
  }

  /**
   * Wipes the password and field values for this entry and its history snapshots.
   *
   * @throws {unknown} Propagates any owned value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * new Entry("Mail").dispose();
   * ```
   */
  public dispose(): void {
    disposeEntries([this]);
  }

  /**
   * Disposes the entry when it leaves a `using` scope.
   *
   * @throws {unknown} Propagates any owned value's disposal callback failure.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }
  /**
   * Redacts the entry during JSON serialization.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * JSON.stringify(entry);
   * ```
   */
  public toJSON(): string {
    return "[REDACTED]";
  }
  /**
   * Redacts the entry during string conversion.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * String(entry);
   * ```
   */
  public toString(): string {
    return "[REDACTED]";
  }

  /**
   * Describes the entry without revealing its title or values.
   *
   * @returns The Base64 UUID, title length in UTF-16 code units, field count, and history count.
   * @example
   * ```ts
   * import { Entry } from "@neotales/keepass";
   * using entry = new Entry("Mail");
   * Reflect.get(entry, Symbol.for("nodejs.util.inspect.custom")).call(entry);
   * ```
   */
  public [inspect](): string {
    return `Entry { id: ${this.id.toBase64()}, titleLength: ${this.title.length}, fields: ${this.fields.length}, history: ${this.history.length} }`;
  }
}

/** A KeePass group containing entries and child groups. */
export class Group {
  /** Stable identifier for this group. */
  public id: KeePassUuid;
  /** Group name used by path lookup. */
  public name: string;
  /** Group notes. */
  public notes = "";
  /** Built-in icon identifier; defaults to `48`. */
  public iconId = 48;
  /** Custom icon UUID, or the zero UUID when unset. */
  public customIconId: KeePassUuid = KeePassUuid.ZERO;
  /** Whether KeePass should display the group expanded. */
  public isExpanded = true;
  /** Auto-type override; `undefined` leaves the setting inherited. */
  public enableAutoType: boolean | undefined;
  /** Search override; `undefined` leaves the setting inherited. */
  public enableSearching: boolean | undefined;
  /** Default keystroke sequence for auto-type in this group. */
  public defaultAutoTypeSequence = "";
  /** Last top-visible entry UUID, or the zero UUID when unset. */
  public lastTopVisibleEntryId: KeePassUuid = KeePassUuid.ZERO;
  /** Previous parent group UUID, or the zero UUID when unset. */
  public previousParentGroupId: KeePassUuid = KeePassUuid.ZERO;
  /** Group tags in document order. */
  public tags: string[] = [];
  /** Group timestamps and usage information. */
  public times: KeePassTimes = defaultTimes();
  /** Custom metadata attached to this group. */
  public customData: CustomData = new CustomData();
  /** Owned child groups in document order. */
  public readonly groups: Group[] = [];
  /** Owned entries in document order. */
  public readonly entries: Entry[] = [];

  /**
   * Creates an empty group.
   *
   * @param name Initial group name.
   * @param id Group UUID; defaults to a freshly generated UUID.
   * @example
   * ```ts
   * import { Group } from "@neotales/keepass";
   * using group = new Group("Work");
   * ```
   */
  public constructor(name: string, id: KeePassUuid = freshUuid()) {
    this.name = name;
    this.id = id;
  }

  /**
   * Copies the group tree while retaining UUIDs and binary references.
   *
   * @returns A group with independent child groups, entries, and protected values.
   * @throws {KeePassError} With code `KEEPASS_INVALID` for disposed values, cyclic or shared
   * groups or entries, or group nesting or entry history deeper than 256 links.
   * @example
   * ```ts
   * import { Group } from "@neotales/keepass";
   * using group = new Group("Work");
   * using copy = group.clone();
   * ```
   */
  public clone(): Group {
    validateGroupTree(this);
    const result = new Group(this.name, this.id);
    result.notes = this.notes;
    result.iconId = this.iconId;
    result.customIconId = this.customIconId;
    result.isExpanded = this.isExpanded;
    result.enableAutoType = this.enableAutoType;
    result.enableSearching = this.enableSearching;
    result.defaultAutoTypeSequence = this.defaultAutoTypeSequence;
    result.lastTopVisibleEntryId = this.lastTopVisibleEntryId;
    result.previousParentGroupId = this.previousParentGroupId;
    result.tags = [...this.tags];
    result.times = { ...this.times };
    result.customData = this.customData.clone();
    for (const entry of this.entries) {
      result.entries.push(entry.clone());
    }
    for (const group of this.groups) {
      result.groups.push(group.clone());
    }
    return result;
  }

  /**
   * Wipes owned entry values throughout this group and its descendants.
   *
   * @throws {unknown} Propagates any owned value's disposal callback failure.
   * @example
   * ```ts
   * import { Group } from "@neotales/keepass";
   * new Group("Work").dispose();
   * ```
   */
  public dispose(): void {
    disposeGroups([this]);
  }

  /**
   * Disposes the group tree when it leaves a `using` scope.
   *
   * @throws {unknown} Propagates any owned value's disposal callback failure.
   * @example
   * ```ts
   * import { Group } from "@neotales/keepass";
   * using group = new Group("Work");
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }
  /**
   * Redacts the group during JSON serialization.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { Group } from "@neotales/keepass";
   * JSON.stringify(new Group("Work"));
   * ```
   */
  public toJSON(): string {
    return "[REDACTED]";
  }
  /**
   * Redacts the group during string conversion.
   *
   * @returns The literal string `[REDACTED]`.
   * @example
   * ```ts
   * import { Group } from "@neotales/keepass";
   * String(new Group("Work"));
   * ```
   */
  public toString(): string {
    return "[REDACTED]";
  }

  /**
   * Describes the group without revealing entry values.
   *
   * @returns The Base64 UUID, group name, and counts of immediate entries and child groups.
   * @example
   * ```ts
   * import { Group } from "@neotales/keepass";
   * const group = new Group("Work");
   * Reflect.get(group, Symbol.for("nodejs.util.inspect.custom")).call(group);
   * ```
   */
  public [inspect](): string {
    return `Group { id: ${this.id.toBase64()}, name: ${this.name}, entries: ${this.entries.length}, groups: ${this.groups.length} }`;
  }
}

const MAX_MODEL_DEPTH = 256;

function validateEntryTree(root: Entry): void {
  validateEntryGraph(root, new Set<Entry>());
}

function validateEntryGraph(root: Entry, seen: Set<Entry>): void {
  const stack: Array<{ entry: Entry; depth: number }> = [{
    entry: root,
    depth: 0,
  }];
  while (stack.length > 0) {
    const { entry, depth } = stack.pop()!;
    if (depth > MAX_MODEL_DEPTH || seen.has(entry)) {
      throw invalidArgument("entry history is cyclic, shared, or too deep");
    }
    seen.add(entry);
    for (const history of entry.history) {
      stack.push({ entry: history, depth: depth + 1 });
    }
  }
}

function validateGroupTree(root: Group): void {
  const seenGroups = new Set<Group>();
  const seenEntries = new Set<Entry>();
  const groups: Array<{ group: Group; depth: number }> = [{
    group: root,
    depth: 0,
  }];
  while (groups.length > 0) {
    const { group, depth } = groups.pop()!;
    if (depth > MAX_MODEL_DEPTH || seenGroups.has(group)) {
      throw invalidArgument("group tree is cyclic, shared, or too deep");
    }
    seenGroups.add(group);
    for (const entry of group.entries) {
      validateEntryGraph(entry, seenEntries);
    }
    for (const child of group.groups) {
      groups.push({ group: child, depth: depth + 1 });
    }
  }
}

function disposeEntries(roots: readonly Entry[]): void {
  const seen = new Set<Entry>();
  const stack = [...roots];
  while (stack.length > 0) {
    const entry = stack.pop()!;
    if (seen.has(entry)) continue;
    seen.add(entry);
    entry.password.dispose();
    for (const field of entry.fields) field.dispose();
    for (const history of entry.history) stack.push(history);
  }
}

function disposeGroups(roots: readonly Group[]): void {
  const seen = new Set<Group>();
  const entries: Entry[] = [];
  const stack = [...roots];
  while (stack.length > 0) {
    const group = stack.pop()!;
    if (seen.has(group)) continue;
    seen.add(group);
    for (const entry of group.entries) entries.push(entry);
    for (const child of group.groups) stack.push(child);
  }
  disposeEntries(entries);
}

/** A database icon with its encoded image bytes and optional metadata. */
export class CustomIcon {
  /** UUID used by groups and entries to reference this icon. */
  public id: KeePassUuid;
  /** Owned encoded image bytes. */
  public data: Uint8Array;
  /** Optional display name. */
  public name: string | undefined;
  /** Last modification time in seconds since year 1, if recorded. */
  public lastModification: number | undefined;
  /**
   * Creates an icon by copying its bytes without validating the image format.
   *
   * @param id Icon UUID.
   * @param data Encoded image bytes to copy.
   * @param name Optional display name.
   * @param lastModification Optional last modification time in seconds since year 1.
   * @throws {TypeError} If the input byte view has a detached buffer.
   * @example
   * ```ts
   * import { CustomIcon, KeePassUuid } from "@neotales/keepass";
   * const id = new KeePassUuid(crypto.getRandomValues(new Uint8Array(16)));
   * const icon = new CustomIcon(id, new Uint8Array(), "Work");
   * ```
   */
  public constructor(
    id: KeePassUuid,
    data: Uint8Array,
    name?: string,
    lastModification?: number,
  ) {
    this.id = id;
    this.data = Uint8Array.from(data);
    this.name = name;
    this.lastModification = lastModification;
  }

  /**
   * Copies the icon while retaining its UUID and metadata.
   *
   * @returns An icon with independently owned image bytes.
   * @throws {TypeError} If the stored image byte view has a detached buffer.
   * @example
   * ```ts
   * import { CustomIcon, KeePassUuid } from "@neotales/keepass";
   * const icon = new CustomIcon(KeePassUuid.ZERO, new Uint8Array());
   * const copy = icon.clone();
   * ```
   */
  public clone(): CustomIcon {
    return new CustomIcon(
      this.id,
      Uint8Array.from(this.data),
      this.name,
      this.lastModification,
    );
  }

  /**
   * Describes the icon without revealing its image data or name.
   *
   * @returns The Base64 UUID, image byte length, and name length in UTF-16 code units.
   * @example
   * ```ts
   * import { CustomIcon, KeePassUuid } from "@neotales/keepass";
   * const icon = new CustomIcon(KeePassUuid.ZERO, new Uint8Array());
   * Reflect.get(icon, Symbol.for("nodejs.util.inspect.custom")).call(icon);
   * ```
   */
  public [inspect](): string {
    return `CustomIcon { id: ${this.id.toBase64()}, bytes: ${this.data.length}, nameLength: ${
      this.name?.length ?? 0
    } }`;
  }
}

/** A deletion record for an entry or group used during merges. */
export class DeletedObject {
  /** UUID of the deleted entry or group. */
  public id: KeePassUuid;
  /** Deletion time in seconds since year 1. */
  public deletedAt: number;
  /**
   * Creates a deletion record.
   *
   * @param id UUID of the deleted entry or group.
   * @param deletedAt Deletion time in seconds since year 1.
   * @example
   * ```ts
   * import { DeletedObject, KeePassTimestamp, KeePassUuid } from "@neotales/keepass";
   * const id = new KeePassUuid(crypto.getRandomValues(new Uint8Array(16)));
   * const record = new DeletedObject(id, KeePassTimestamp.fromUnixSeconds(1_700_000_000));
   * ```
   */
  public constructor(id: KeePassUuid, deletedAt: number) {
    this.id = id;
    this.deletedAt = deletedAt;
  }
}

/** Database-wide settings and metadata, with timestamps in seconds since year 1. */
export class Metadata {
  /** Name of the application that generated the database. */
  public generator = "";
  /** Display name of the database. */
  public name = "";
  /** Database description. */
  public description = "";
  /** Default username setting for new entries. */
  public defaultUsername = "";
  /** Last modification time of the database settings, if recorded. */
  public settingsChanged: number | undefined;
  /** Last modification time of the database name, if recorded. */
  public databaseNameChanged: number | undefined;
  /** Last modification time of the database description, if recorded. */
  public databaseDescriptionChanged: number | undefined;
  /** Last modification time of the default username, if recorded. */
  public defaultUsernameChanged: number | undefined;
  /** Last master key change time, if recorded. */
  public masterKeyChanged: number | undefined;
  /** History retention setting in days; defaults to `365`. */
  public maintenanceHistoryDays = 365;
  /** Preferred database color, if set. */
  public color: KeePassColor = new KeePassColor();
  /** Recommended master key change interval in days, or `-1` for no recommendation. */
  public masterKeyChangeRec: number = -1;
  /** Required master key change interval in days, or `-1` for no requirement. */
  public masterKeyChangeForce: number = -1;
  /** Whether KeePass should require a one-time master key change. */
  public masterKeyChangeForceOnce = false;
  /** Whether the database asks KeePass to protect entry titles in memory. */
  public protectTitle = false;
  /** Whether the database asks KeePass to protect usernames in memory. */
  public protectUsername = false;
  /** Whether the database asks KeePass to protect passwords in memory. */
  public protectPassword = false;
  /** Whether the database asks KeePass to protect entry URLs in memory. */
  public protectUrl = false;
  /** Whether the database asks KeePass to protect entry notes in memory. */
  public protectNotes = false;
  /** Whether the database has an explicit memory protection settings section. */
  public memoryProtection = false;
  /** Whether the recycle bin setting is enabled. */
  public recycleBinEnabled = true;
  /** Recycle bin group UUID, or the zero UUID when unset. */
  public recycleBinUuid: KeePassUuid = KeePassUuid.ZERO;
  /** Last modification time of the recycle bin settings, if recorded. */
  public recycleBinChanged: number | undefined;
  /** Entry templates group UUID, or the zero UUID when unset. */
  public templatesUuid: KeePassUuid = KeePassUuid.ZERO;
  /** Last modification time of the templates group setting, if recorded. */
  public templatesChanged: number | undefined;
  /** Last selected group UUID, or the zero UUID when unset. */
  public selectedGroupUuid: KeePassUuid = KeePassUuid.ZERO;
  /** Last top-visible group UUID, or the zero UUID when unset. */
  public topVisibleGroupUuid: KeePassUuid = KeePassUuid.ZERO;
  /** Maximum history snapshots per entry; `-1` means unlimited and `undefined` means unspecified. */
  public historyMaxItems: number | undefined;
  /** History size limit in bytes; `-1` means unlimited and `undefined` means unspecified. */
  public historyMaxSize: number | undefined;
  /** Database metadata timestamps and usage information. */
  public times: KeePassTimes = defaultTimes();
  /** Custom metadata attached to the database. */
  public customData: CustomData = new CustomData();
  /** Custom icons available to the database's groups and entries. */
  public customIcons: CustomIcon[] = [];
  /** Binary payloads carried in legacy XML metadata. */
  public legacyBinaries: Uint8Array[] = [];
}

/** Alias for database-wide metadata. */
export type KeePassMeta = Metadata;
/** Alias for a KeePass group. */
export type KeePassGroup = Group;
/** Alias for a KeePass entry. */
export type KeePassEntry = Entry;
/** Alias for a KeePass entry field. */
export type KeePassField = Field;
/** Alias for a named binary pool reference. */
export type KeePassAttachment = Attachment;

/** Chooses which side to retain when matching objects conflict during a merge. */
export enum MergeStrategy {
  /** Retain the matching object from the target. */
  KeepTarget = "keep-target",
  /** Use the matching object from the source. */
  PreferSource = "prefer-source",
  /** Use the source only when its modification timestamp is strictly newer. */
  NewestModification = "newest-modification",
}

function freshUuid(): KeePassUuid {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return new KeePassUuid(bytes);
}

function equal(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length &&
    left.every((value, index) => value === right[index]);
}
