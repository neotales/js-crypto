import { KeePassUuid } from "./primitives.ts";
import { VariantDictionary } from "./variant_dictionary.ts";
import { BinaryPool, CustomData, Entry, Group, MergeStrategy, Metadata } from "./metadata.ts";
import { PathOptions } from "./path.ts";
declare const inspect: unique symbol;
/** Mutable in-memory KeePass database and its owned resources. */
export declare class Database {
    /** Database metadata. */
    meta: Metadata;
    /** Root group of the database tree. */
    root: Group;
    /** UUIDs and deletion times of deleted objects. */
    readonly deletedObjects: Array<{
        id: KeePassUuid;
        deletedAt: number;
    }>;
    /** Pool containing attachment data owned by this database. */
    readonly binaryPool: BinaryPool;
    /** Public custom data. */
    publicCustomData: CustomData;
    /** Typed public custom data from the file header. */
    typedPublicCustomData: VariantDictionary;
    /** Whether the loaded document can be saved without losing data. */
    canSaveLosslessly: boolean;
    private disposed;
    /**
     * Creates an empty database.
     *
     * @param binaryPool Attachment pool to own; defaults to an empty pool.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * const database = new Database();
     * ```
     */
    constructor(binaryPool?: BinaryPool);
    /**
     * Whether this database has been disposed.
     *
     * @returns True after disposal.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().isDisposed;
     * ```
     */
    get isDisposed(): boolean;
    /**
     * Alias for `isDisposed` (vael:keepass-aligned).
     *
     * @returns True after disposal.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().closed;
     * ```
     */
    get closed(): boolean;
    /** Rejects operations on a disposed database. */
    private assertOpen;
    /**
     * Finds an entry by UUID.
     *
     * @param id Entry UUID.
     * @returns Matching entry, or undefined.
     * @throws {KeePassError} If the database is closed.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * const db = new Database();
     * db.findEntry(db.root.id);
     * ```
     */
    findEntry(id: KeePassUuid): Entry | undefined;
    /**
     * Finds a group by UUID.
     *
     * @param id Group UUID.
     * @returns Matching group, or undefined.
     * @throws {KeePassError} If the database is closed.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * const db = new Database();
     * db.findGroup(db.root.id);
     * ```
     */
    findGroup(id: KeePassUuid): Group | undefined;
    /**
     * Visits groups and entries in tree order.
     *
     * @param onGroup Called for each group.
     * @param onEntry Called for each entry.
     * @throws {KeePassError} If closed or the tree is cyclic, shared, or deeper than 256.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().walk(() => {}, () => {});
     * ```
     */
    walk(onGroup: (group: Group) => void, onEntry: (entry: Entry) => void): void;
    /**
     * Finds a group by path.
     *
     * @param path Group path.
     * @param options Path comparison options.
     * @returns Matching group, or undefined.
     * @throws {KeePassError} If the database is closed or the tree is invalid.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().findGroupByPath("Root");
     * ```
     */
    findGroupByPath(path: string, options?: PathOptions): Group | undefined;
    /**
     * Finds an entry by path.
     *
     * @param path Entry path.
     * @param options Path comparison options.
     * @returns Matching entry, or undefined.
     * @throws {KeePassError} If the database is closed or the tree is invalid.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().findEntryByPath("Root/example");
     * ```
     */
    findEntryByPath(path: string, options?: PathOptions): Entry | undefined;
    /**
     * Finds entries under a group path.
     *
     * @param path Group path prefix.
     * @param options Path comparison options.
     * @returns Matching entries.
     * @throws {KeePassError} If the database is closed or the tree is invalid.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().entriesByPathPrefix("Root");
     * ```
     */
    entriesByPathPrefix(path: string, options?: PathOptions): Entry[];
    /**
     * Removes and disposes a direct child entry.
     *
     * @param group Parent group.
     * @param id Entry UUID.
     * @returns Whether an entry was removed.
     * @throws {KeePassError} If the database is closed.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * const db = new Database();
     * db.removeEntry(db.root, db.root.id);
     * ```
     */
    removeEntry(group: Group, id: KeePassUuid): boolean;
    /**
     * Removes and disposes a direct child group.
     *
     * @param parent Parent group.
     * @param id Group UUID.
     * @returns Whether a group was removed.
     * @throws {KeePassError} If the database is closed.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * const db = new Database();
     * db.removeGroup(db.root, db.root.id);
     * ```
     */
    removeGroup(parent: Group, id: KeePassUuid): boolean;
    /**
     * Clears and disposes entry history.
     *
     * @param entry Entry whose history is cleared.
     * @throws {KeePassError} If the database is closed.
     * @example
     * ```ts
     * import { Database, Entry } from "@neotales/keepass";
     * new Database().clearHistory(new Entry());
     * ```
     */
    clearHistory(entry: Entry): void;
    /**
     * Merges source objects by UUID and strategy while preserving target-only
     * descendants and history. Replacing a live entry keeps distinct target
     * snapshots and adds source snapshots; snapshot deduplication compares
     * content as well as UUID, so multiple versions may share an ID. This is
     * intentionally unlike Rust's wholesale entry replacement.
     *
     * @param source Database to merge from.
     * @param strategy Conflict strategy; defaults to keeping the target.
     * @throws {KeePassError} If either database is closed, a tree is invalid, or an attachment reference is invalid.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().mergeFrom(new Database());
     * ```
     */
    mergeFrom(source: Database, strategy?: MergeStrategy): void;
    /**
     * Copies the database and its owned data.
     *
     * @returns Independent database copy.
     * @throws {KeePassError} If closed or the tree is invalid.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * const copy = new Database().copy();
     * ```
     */
    copy(): Database;
    /**
     * Disposes owned secrets and attachment data; repeated calls are safe.
     *
     * @throws {KeePassError} If disposing an owned value fails.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().dispose();
     * ```
     */
    dispose(): void;
    /**
     * Disposes the database using the explicit resource-management protocol.
     *
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database()[Symbol.dispose]();
     * ```
     */
    [Symbol.dispose](): void;
    /**
     * Redacted serialization: never emits titles, fields, or binary contents.
     *
     * @returns Redacted placeholder.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().toJSON();
     * ```
     */
    toJSON(): string;
    /**
     * Returns a redacted display string.
     *
     * @returns Redacted database description.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * new Database().toString();
     * ```
     */
    toString(): string;
    /**
     * Returns a diagnostic summary without entry contents.
     *
     * @returns Root UUID, entry and binary counts, and disposal state.
     * @throws {KeePassError} If the group tree is cyclic, shared, or too deep.
     * @example
     * ```ts
     * import { Database } from "@neotales/keepass";
     * const db = new Database();
     * db[Symbol.for("nodejs.util.inspect.custom") as keyof Database];
     * ```
     */
    [inspect](): string;
}
export { MergeStrategy };
export type KeePassDatabase = Database;
