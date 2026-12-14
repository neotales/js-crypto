import { KeePassColor, KeePassUuid } from "./primitives.ts";
import { ProtectedValue } from "./secrets.ts";
declare const inspect: unique symbol;
/** Ordered custom key-value data attached to a KeePass object. */
export declare class CustomData {
    /** Custom entries and their optional last modification times in seconds since year 1. */
    readonly items: Array<{
        /** Custom data key. */
        key: string;
        /** Custom data value. */
        value: string;
        /** Last modification time in seconds since year 1, if recorded. */
        lastModification?: number;
    }>;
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
    set(key: string, value: string, lastModification?: number): void;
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
    get(key: string): string | undefined;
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
    clone(): CustomData;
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
export declare function defaultTimes(): KeePassTimes;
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
export declare class Field {
    /** Case-sensitive field key. */
    key: string;
    /** Value owned and disposed by this field. */
    value: ProtectedValue;
    /** Whether the value is marked protected in the serialized document. */
    protectedValue: boolean;
    /** Whether the serialized value asks KeePass to protect it in memory. */
    protectInMemory: boolean;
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
    constructor(key: string, value: ProtectedValue, protectedValue?: boolean, protectInMemory?: boolean);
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
    clone(): Field;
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
    dispose(): void;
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
    [Symbol.dispose](): void;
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
    toJSON(): string;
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
    toString(): string;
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
    [inspect](): string;
}
/** An attachment pool record with protected storage and a serialization flag. */
export declare class BinaryRecord {
    /** Value owned and disposed by this record. */
    readonly value: ProtectedValue;
    /** Whether the record is marked protected in the serialized database. */
    readonly protectedValue: boolean;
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
    constructor(value: ProtectedValue, protectedValue: boolean);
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
    revealBytes(): Uint8Array;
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
    clone(): BinaryRecord;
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
    dispose(): void;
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
    [Symbol.dispose](): void;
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
    toJSON(): string;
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
    toString(): string;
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
    [inspect](): string;
}
/** Owns the indexed binary records referenced by entry attachments. */
export declare class BinaryPool {
    private readonly recordsValue;
    private disposed;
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
    get records(): readonly BinaryRecord[];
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
    get length(): number;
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
    get isDisposed(): boolean;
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
    add(data: Uint8Array | ProtectedValue, protectedValue: boolean): number;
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
    get(reference: number): BinaryRecord | undefined;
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
    find(data: Uint8Array, protectedValue: boolean): number | undefined;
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
    clone(): BinaryPool;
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
    dispose(): void;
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
    [Symbol.dispose](): void;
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
    toJSON(): string;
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
    toString(): string;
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
    [inspect](): string;
}
/** A named reference to a record in the database's binary pool. */
export interface Attachment {
    /** Attachment name as shown on the entry. */
    name: string;
    /** Zero-based index of the binary record in the database's pool. */
    reference: number;
}
/** A mutable KeePass entry with fields, attachments, and history. */
export declare class Entry {
    /** Stable identifier for this entry. */
    id: KeePassUuid;
    private titleValue;
    private usernameValue;
    private urlValue;
    /** URL override stored separately from the standard URL field. */
    overrideUrl: string;
    private notesValue;
    private passwordValue;
    /** Built-in icon identifier; defaults to `48`. */
    iconId: number;
    /** Custom icon UUID, or the zero UUID when unset. */
    customIconId: KeePassUuid;
    /** Foreground color override, if set. */
    foregroundColor: KeePassColor;
    /** Background color override, if set. */
    backgroundColor: KeePassColor;
    /** Password quality-check setting, or `undefined` when unspecified. */
    qualityCheck: boolean | undefined;
    /** Previous parent group UUID, or the zero UUID when unset. */
    previousParentGroupId: KeePassUuid;
    /** Entry tags in document order. */
    tags: string[];
    /** Entry timestamps and usage information. */
    times: KeePassTimes;
    /** Owned fields; use the editing methods to keep standard field projections in sync. */
    readonly fields: Field[];
    /** Named references to attachment records in the database's binary pool. */
    readonly attachments: Attachment[];
    /** Default and window-specific auto-type behavior. */
    autoType: AutoType;
    /** Custom metadata attached to this entry. */
    customData: CustomData;
    /** Owned history snapshots in document order. */
    readonly history: Entry[];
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
    constructor(title: string, id?: KeePassUuid);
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
    get title(): string;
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
    set title(value: string);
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
    get username(): string;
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
    set username(value: string);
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
    get url(): string;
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
    set url(value: string);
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
    get notes(): string;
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
    set notes(value: string);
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
    get password(): ProtectedValue;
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
    set password(value: ProtectedValue);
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
    setTitle(value: string): void;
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
    setUsername(value: string): void;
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
    setUrl(value: string): void;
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
    setNotes(value: string): void;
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
    setPassword(value: ProtectedValue): void;
    /** Synchronizes a standard text field, if present, with its live projection. */
    private setTextProjection;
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
    field(key: string): Field | undefined;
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
    setField(field: Field): void;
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
    removeField(key: string): boolean;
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
    clearHistory(): void;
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
    clone(): Entry;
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
    dispose(): void;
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
    [Symbol.dispose](): void;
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
    toJSON(): string;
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
    toString(): string;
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
    [inspect](): string;
}
/** A KeePass group containing entries and child groups. */
export declare class Group {
    /** Stable identifier for this group. */
    id: KeePassUuid;
    /** Group name used by path lookup. */
    name: string;
    /** Group notes. */
    notes: string;
    /** Built-in icon identifier; defaults to `48`. */
    iconId: number;
    /** Custom icon UUID, or the zero UUID when unset. */
    customIconId: KeePassUuid;
    /** Whether KeePass should display the group expanded. */
    isExpanded: boolean;
    /** Auto-type override; `undefined` leaves the setting inherited. */
    enableAutoType: boolean | undefined;
    /** Search override; `undefined` leaves the setting inherited. */
    enableSearching: boolean | undefined;
    /** Default keystroke sequence for auto-type in this group. */
    defaultAutoTypeSequence: string;
    /** Last top-visible entry UUID, or the zero UUID when unset. */
    lastTopVisibleEntryId: KeePassUuid;
    /** Previous parent group UUID, or the zero UUID when unset. */
    previousParentGroupId: KeePassUuid;
    /** Group tags in document order. */
    tags: string[];
    /** Group timestamps and usage information. */
    times: KeePassTimes;
    /** Custom metadata attached to this group. */
    customData: CustomData;
    /** Owned child groups in document order. */
    readonly groups: Group[];
    /** Owned entries in document order. */
    readonly entries: Entry[];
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
    constructor(name: string, id?: KeePassUuid);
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
    clone(): Group;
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
    dispose(): void;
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
    [Symbol.dispose](): void;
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
    toJSON(): string;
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
    toString(): string;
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
    [inspect](): string;
}
/** A database icon with its encoded image bytes and optional metadata. */
export declare class CustomIcon {
    /** UUID used by groups and entries to reference this icon. */
    id: KeePassUuid;
    /** Owned encoded image bytes. */
    data: Uint8Array;
    /** Optional display name. */
    name: string | undefined;
    /** Last modification time in seconds since year 1, if recorded. */
    lastModification: number | undefined;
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
    constructor(id: KeePassUuid, data: Uint8Array, name?: string, lastModification?: number);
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
    clone(): CustomIcon;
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
    [inspect](): string;
}
/** A deletion record for an entry or group used during merges. */
export declare class DeletedObject {
    /** UUID of the deleted entry or group. */
    id: KeePassUuid;
    /** Deletion time in seconds since year 1. */
    deletedAt: number;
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
    constructor(id: KeePassUuid, deletedAt: number);
}
/** Database-wide settings and metadata, with timestamps in seconds since year 1. */
export declare class Metadata {
    /** Name of the application that generated the database. */
    generator: string;
    /** Display name of the database. */
    name: string;
    /** Database description. */
    description: string;
    /** Default username setting for new entries. */
    defaultUsername: string;
    /** Last modification time of the database settings, if recorded. */
    settingsChanged: number | undefined;
    /** Last modification time of the database name, if recorded. */
    databaseNameChanged: number | undefined;
    /** Last modification time of the database description, if recorded. */
    databaseDescriptionChanged: number | undefined;
    /** Last modification time of the default username, if recorded. */
    defaultUsernameChanged: number | undefined;
    /** Last master key change time, if recorded. */
    masterKeyChanged: number | undefined;
    /** History retention setting in days; defaults to `365`. */
    maintenanceHistoryDays: number;
    /** Preferred database color, if set. */
    color: KeePassColor;
    /** Recommended master key change interval in days, or `-1` for no recommendation. */
    masterKeyChangeRec: number;
    /** Required master key change interval in days, or `-1` for no requirement. */
    masterKeyChangeForce: number;
    /** Whether KeePass should require a one-time master key change. */
    masterKeyChangeForceOnce: boolean;
    /** Whether the database asks KeePass to protect entry titles in memory. */
    protectTitle: boolean;
    /** Whether the database asks KeePass to protect usernames in memory. */
    protectUsername: boolean;
    /** Whether the database asks KeePass to protect passwords in memory. */
    protectPassword: boolean;
    /** Whether the database asks KeePass to protect entry URLs in memory. */
    protectUrl: boolean;
    /** Whether the database asks KeePass to protect entry notes in memory. */
    protectNotes: boolean;
    /** Whether the database has an explicit memory protection settings section. */
    memoryProtection: boolean;
    /** Whether the recycle bin setting is enabled. */
    recycleBinEnabled: boolean;
    /** Recycle bin group UUID, or the zero UUID when unset. */
    recycleBinUuid: KeePassUuid;
    /** Last modification time of the recycle bin settings, if recorded. */
    recycleBinChanged: number | undefined;
    /** Entry templates group UUID, or the zero UUID when unset. */
    templatesUuid: KeePassUuid;
    /** Last modification time of the templates group setting, if recorded. */
    templatesChanged: number | undefined;
    /** Last selected group UUID, or the zero UUID when unset. */
    selectedGroupUuid: KeePassUuid;
    /** Last top-visible group UUID, or the zero UUID when unset. */
    topVisibleGroupUuid: KeePassUuid;
    /** Maximum history snapshots per entry; `-1` means unlimited and `undefined` means unspecified. */
    historyMaxItems: number | undefined;
    /** History size limit in bytes; `-1` means unlimited and `undefined` means unspecified. */
    historyMaxSize: number | undefined;
    /** Database metadata timestamps and usage information. */
    times: KeePassTimes;
    /** Custom metadata attached to the database. */
    customData: CustomData;
    /** Custom icons available to the database's groups and entries. */
    customIcons: CustomIcon[];
    /** Binary payloads carried in legacy XML metadata. */
    legacyBinaries: Uint8Array[];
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
export declare enum MergeStrategy {
    /** Retain the matching object from the target. */
    KeepTarget = "keep-target",
    /** Use the matching object from the source. */
    PreferSource = "prefer-source",
    /** Use the source only when its modification timestamp is strictly newer. */
    NewestModification = "newest-modification"
}
export {};
