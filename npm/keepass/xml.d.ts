import { KeePassUuid } from "./primitives.ts";
import { type InnerRandomStream } from "./inner_stream.ts";
import { type XmlParserOptions } from "./xml/parser.ts";
import type { XmlDocument, XmlNode } from "./xml/ast.ts";
export interface SemanticTimes {
    created?: number;
    modified?: number;
    accessed?: number;
    expires?: number;
    expiresEnabled?: boolean;
    usageCount?: number;
    locationChanged?: number;
}
export interface SemanticCustomDataItem {
    key: string;
    value: string;
    lastModification?: number;
}
export interface SemanticCustomData {
    items: SemanticCustomDataItem[];
}
export interface SemanticCustomIcon {
    id: KeePassUuid;
    data: Uint8Array;
    name?: string;
    lastModification?: number;
}
export interface SemanticAutoTypeAssociation {
    window: string;
    keystrokes: string;
}
export interface SemanticAutoType {
    enabled?: boolean;
    obfuscated?: boolean;
    defaultSequence: string;
    associations: SemanticAutoTypeAssociation[];
}
export interface SemanticField {
    key: string;
    value: string;
    bytes?: Uint8Array;
    protected: boolean;
    protectInMemory: boolean;
}
export interface SemanticBinary {
    key: string;
    reference?: number;
    data?: Uint8Array;
    protected: boolean;
}
export interface SemanticEntry {
    id: KeePassUuid;
    name: string;
    username: string;
    url: string;
    overrideUrl?: string;
    notes: string;
    iconId: number;
    customIconId?: KeePassUuid;
    foregroundColor?: string;
    backgroundColor?: string;
    qualityCheck?: boolean;
    previousParentGroupId?: KeePassUuid;
    tags: string[];
    times: SemanticTimes;
    fields: SemanticField[];
    attachments: SemanticBinary[];
    autoType: SemanticAutoType;
    customData: SemanticCustomData;
    history: SemanticEntry[];
}
export interface SemanticGroup {
    id: KeePassUuid;
    name: string;
    notes: string;
    iconId: number;
    customIconId?: KeePassUuid;
    isExpanded: boolean;
    enableAutoType?: boolean;
    enableSearching?: boolean;
    defaultAutoTypeSequence: string;
    lastTopVisibleEntryId?: KeePassUuid;
    previousParentGroupId?: KeePassUuid;
    tags: string[];
    times: SemanticTimes;
    customData: SemanticCustomData;
    entries: SemanticEntry[];
    groups: SemanticGroup[];
}
export interface SemanticMeta {
    generator: string;
    name: string;
    description: string;
    defaultUsername: string;
    settingsChanged?: number;
    databaseNameChanged?: number;
    databaseDescriptionChanged?: number;
    defaultUsernameChanged?: number;
    masterKeyChanged?: number;
    maintenanceHistoryDays: number;
    color?: string;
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
    recycleBinUuid?: KeePassUuid;
    recycleBinChanged?: number;
    templatesUuid?: KeePassUuid;
    templatesChanged?: number;
    selectedGroupUuid?: KeePassUuid;
    topVisibleGroupUuid?: KeePassUuid;
    historyMaxItems?: number;
    historyMaxSize?: number;
    times: SemanticTimes;
    customData: SemanticCustomData;
    customIcons: SemanticCustomIcon[];
    legacyBinaries: Uint8Array[];
    binaries: SemanticLegacyBinary[];
}
export interface SemanticLegacyBinary {
    id: number;
    data: Uint8Array;
    protected: boolean;
}
export interface SemanticDeletedObject {
    id: KeePassUuid;
    deletedAt: number;
}
export interface SemanticDatabase {
    meta: SemanticMeta;
    root: SemanticGroup;
    deletedObjects: SemanticDeletedObject[];
    binaries: Array<{
        data: Uint8Array;
        protected: boolean;
    }>;
    canSaveLosslessly: boolean;
    preservedUnknown: XmlNode[];
    expectedHeaderHash?: Uint8Array;
}
export interface SemanticXmlOptions extends XmlParserOptions {
    preserveUnknown?: boolean;
    innerStream?: InnerRandomStream;
    innerStreamId?: 2 | 3;
    innerStreamKey?: Uint8Array;
    innerStreamOffset?: number;
    innerBinaries?: Array<{
        data: Uint8Array;
        protected: boolean;
    }>;
    /**
     * Interpret XML `Binary Value Ref` numbers as legacy `<Meta><Binaries>`
     * `ID` values. Plain XML import defaults to `true`; KDBX4 inner-header
     * payloads use positional indexes and must pass `false`.
     */
    legacyBinaryReferences?: boolean;
    legacyReferences?: Map<number, number>;
}
/**
 * Parses bounded KeePass XML into a semantic document. Plain XML attachment
 * references default to legacy binary IDs; unknown XML is retained only when
 * `preserveUnknown` is enabled and still blocks lossless export.
 */
export declare function importXml(input: Uint8Array | string | ReadableStream<Uint8Array>, options?: SemanticXmlOptions): Promise<SemanticDatabase>;
export declare function parseSemanticXml(input: Uint8Array | string | ReadableStream<Uint8Array>, options?: SemanticXmlOptions): Promise<SemanticDatabase>;
export declare function parseSemanticDocument(document: XmlDocument, options?: SemanticXmlOptions): Promise<SemanticDatabase>;
/**
 * Exports semantic data as plain KeePass XML, never an encrypted KDBX file.
 * Refuses unknown/lossy input and protected fields or binaries.
 */
export declare function exportXml(database: SemanticDatabase): Uint8Array;
export declare function exportSemanticXml(database: SemanticDatabase): Uint8Array;
/**
 * Serializes a validated semantic document for an encrypted KDBX payload.
 * Protected values are transformed in XML traversal order using the supplied
 * caller-owned inner stream. This is internal codec support; plain export
 * remains fail-closed and does not accept a stream.
 */
export declare function writeEncryptedSemanticXml(database: SemanticDatabase, protectedStream: InnerRandomStream, binaryStorage: "legacy-xml" | "inner-header"): Uint8Array;
