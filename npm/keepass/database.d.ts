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
    findEntry(id: KeePassUuid): Entry | undefined;
    findGroup(id: KeePassUuid): Group | undefined;
    walk(onGroup: (group: Group) => void, onEntry: (entry: Entry) => void): void;
    findGroupByPath(path: string, options?: PathOptions): Group | undefined;
    findEntryByPath(path: string, options?: PathOptions): Entry | undefined;
    entriesByPathPrefix(path: string, options?: PathOptions): Entry[];
    removeEntry(group: Group, id: KeePassUuid): boolean;
    removeGroup(parent: Group, id: KeePassUuid): boolean;
    clearHistory(entry: Entry): void;
    mergeFrom(source: Database, strategy?: MergeStrategy): void;
    copy(): Database;
    dispose(): void;
    [inspect](): string;
}
export { MergeStrategy };
export type KeePassDatabase = Database;
