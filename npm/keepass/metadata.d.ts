import { KeePassColor, KeePassUuid } from "./primitives.ts";
import { ProtectedValue } from "./secrets.ts";
declare const inspect: unique symbol;
export declare class CustomData {
    readonly items: Array<{
        key: string;
        value: string;
        lastModification?: number;
    }>;
    set(key: string, value: string, lastModification?: number): void;
    get(key: string): string | undefined;
    clone(): CustomData;
}
export interface KeePassTimes {
    created: number;
    modified: number;
    accessed: number;
    expires: number;
    expiresEnabled: boolean;
    usageCount: number;
    locationChanged: number;
}
export declare function defaultTimes(): KeePassTimes;
export interface AutoTypeAssociation {
    window: string;
    keystrokes: string;
}
export interface AutoType {
    enabled?: boolean;
    obfuscated?: boolean;
    defaultSequence: string;
    associations: AutoTypeAssociation[];
}
export declare class Field {
    key: string;
    value: ProtectedValue;
    protectedValue: boolean;
    protectInMemory: boolean;
    constructor(key: string, value: ProtectedValue, protectedValue?: boolean, protectInMemory?: boolean);
    clone(): Field;
    dispose(): void;
    [inspect](): string;
}
export declare class BinaryRecord {
    readonly value: ProtectedValue;
    readonly protectedValue: boolean;
    constructor(value: ProtectedValue, protectedValue: boolean);
    revealBytes(): Uint8Array;
    clone(): BinaryRecord;
    dispose(): void;
    [inspect](): string;
}
export declare class BinaryPool {
    private readonly recordsValue;
    private disposed;
    get records(): readonly BinaryRecord[];
    get length(): number;
    get isDisposed(): boolean;
    add(data: Uint8Array | ProtectedValue, protectedValue: boolean): number;
    get(reference: number): BinaryRecord | undefined;
    find(data: Uint8Array, protectedValue: boolean): number | undefined;
    clone(): BinaryPool;
    dispose(): void;
    [inspect](): string;
}
export interface Attachment {
    name: string;
    reference: number;
}
export declare class Entry {
    id: KeePassUuid;
    title: string;
    username: string;
    url: string;
    overrideUrl: string;
    notes: string;
    password: ProtectedValue;
    iconId: number;
    customIconId: KeePassUuid;
    foregroundColor: KeePassColor;
    backgroundColor: KeePassColor;
    qualityCheck: boolean | undefined;
    previousParentGroupId: KeePassUuid;
    tags: string[];
    times: KeePassTimes;
    readonly fields: Field[];
    readonly attachments: Attachment[];
    autoType: AutoType;
    customData: CustomData;
    readonly history: Entry[];
    constructor(title: string, id?: KeePassUuid);
    field(key: string): Field | undefined;
    setField(field: Field): void;
    removeField(key: string): boolean;
    clearHistory(): void;
    clone(): Entry;
    dispose(): void;
    [inspect](): string;
}
export declare class Group {
    id: KeePassUuid;
    name: string;
    notes: string;
    iconId: number;
    customIconId: KeePassUuid;
    isExpanded: boolean;
    enableAutoType: boolean | undefined;
    enableSearching: boolean | undefined;
    defaultAutoTypeSequence: string;
    lastTopVisibleEntryId: KeePassUuid;
    previousParentGroupId: KeePassUuid;
    tags: string[];
    times: KeePassTimes;
    customData: CustomData;
    readonly groups: Group[];
    readonly entries: Entry[];
    constructor(name: string, id?: KeePassUuid);
    clone(): Group;
    dispose(): void;
    [inspect](): string;
}
export declare class CustomIcon {
    id: KeePassUuid;
    data: Uint8Array;
    name?: string | undefined;
    lastModification?: number | undefined;
    constructor(id: KeePassUuid, data: Uint8Array, name?: string | undefined, lastModification?: number | undefined);
    clone(): CustomIcon;
    [inspect](): string;
}
export declare class DeletedObject {
    id: KeePassUuid;
    deletedAt: number;
    constructor(id: KeePassUuid, deletedAt: number);
}
export declare class Metadata {
    generator: string;
    name: string;
    description: string;
    defaultUsername: string;
    settingsChanged: number | undefined;
    databaseNameChanged: number | undefined;
    databaseDescriptionChanged: number | undefined;
    defaultUsernameChanged: number | undefined;
    masterKeyChanged: number | undefined;
    maintenanceHistoryDays: number;
    color: KeePassColor;
    masterKeyChangeRec: number;
    masterKeyChangeForce: number;
    masterKeyChangeForceOnce: boolean;
    protectTitle: boolean;
    protectUsername: boolean;
    protectPassword: boolean;
    protectUrl: boolean;
    protectNotes: boolean;
    memoryProtection: boolean;
    recycleBinEnabled: boolean;
    recycleBinUuid: KeePassUuid;
    recycleBinChanged: number | undefined;
    templatesUuid: KeePassUuid;
    templatesChanged: number | undefined;
    selectedGroupUuid: KeePassUuid;
    topVisibleGroupUuid: KeePassUuid;
    historyMaxItems: number | undefined;
    historyMaxSize: number | undefined;
    times: KeePassTimes;
    customData: CustomData;
    customIcons: CustomIcon[];
    legacyBinaries: Uint8Array[];
}
export type KeePassMeta = Metadata;
export type KeePassGroup = Group;
export type KeePassEntry = Entry;
export type KeePassField = Field;
export type KeePassAttachment = Attachment;
export declare enum MergeStrategy {
    KeepTarget = "keep-target",
    PreferSource = "prefer-source",
    NewestModification = "newest-modification"
}
export {};
