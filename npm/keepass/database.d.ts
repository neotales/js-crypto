import { KeePassUuid } from "./primitives.ts";
import { VariantDictionary } from "./variant_dictionary.ts";
import { BinaryPool, CustomData, Entry, Group, MergeStrategy, Metadata } from "./metadata.ts";
import { PathOptions } from "./path.ts";
declare const inspect: unique symbol;
export declare class Database {
    meta: Metadata;
    root: Group;
    readonly deletedObjects: Array<{
        id: KeePassUuid;
        deletedAt: number;
    }>;
    readonly binaryPool: BinaryPool;
    publicCustomData: CustomData;
    typedPublicCustomData: VariantDictionary;
    canSaveLosslessly: boolean;
    private disposed;
    constructor(binaryPool?: BinaryPool);
    get isDisposed(): boolean;
    /** Alias for `isDisposed` (vael:keepass-aligned). */
    get closed(): boolean;
    private assertOpen;
    findEntry(id: KeePassUuid): Entry | undefined;
    findGroup(id: KeePassUuid): Group | undefined;
    walk(onGroup: (group: Group) => void, onEntry: (entry: Entry) => void): void;
    findGroupByPath(path: string, options?: PathOptions): Group | undefined;
    findEntryByPath(path: string, options?: PathOptions): Entry | undefined;
    entriesByPathPrefix(path: string, options?: PathOptions): Entry[];
    removeEntry(group: Group, id: KeePassUuid): boolean;
    removeGroup(parent: Group, id: KeePassUuid): boolean;
    clearHistory(entry: Entry): void;
    /**
     * Merges source objects by UUID and strategy while preserving target-only
     * descendants and history. Replacing a live entry keeps distinct target
     * snapshots and adds source snapshots; snapshot deduplication compares
     * content as well as UUID, so multiple versions may share an ID. This is
     * intentionally unlike Rust's wholesale entry replacement.
     */
    mergeFrom(source: Database, strategy?: MergeStrategy): void;
    copy(): Database;
    dispose(): void;
    [Symbol.dispose](): void;
    /** Redacted serialization: never emits titles, fields, or binary contents. */
    toJSON(): string;
    toString(): string;
    [inspect](): string;
}
export { MergeStrategy };
export type KeePassDatabase = Database;
