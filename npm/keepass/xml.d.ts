import { KeePassUuid } from "./primitives.ts";
import { type InnerRandomStream } from "./inner_stream.ts";
import { type XmlParserOptions } from "./xml/parser.ts";
import type { XmlDocument, XmlNode } from "./xml/ast.ts";
/** Timestamps and usage information associated with a database object. */
export interface SemanticTimes {
    /** Creation time. */
    created?: number;
    /** Last modification time. */
    modified?: number;
    /** Last access time. */
    accessed?: number;
    /** Expiry time. */
    expires?: number;
    /** Whether expiry is enabled. */
    expiresEnabled?: boolean;
    /** Number of uses. */
    usageCount?: number;
    /** Last change of parent location. */
    locationChanged?: number;
}
/** A custom data key and value. */
export interface SemanticCustomDataItem {
    /** Item key. */
    key: string;
    /** Item value. */
    value: string;
    /** Last modification time, if available. */
    lastModification?: number;
}
/** Collection of custom data items. */
export interface SemanticCustomData {
    /** Items in document order. */
    items: SemanticCustomDataItem[];
}
/** A custom database icon. */
export interface SemanticCustomIcon {
    /** Icon UUID. */
    id: KeePassUuid;
    /** Encoded icon data. */
    data: Uint8Array;
    /** Optional icon name. */
    name?: string;
    /** Last modification time, if available. */
    lastModification?: number;
}
/** An auto-type window association. */
export interface SemanticAutoTypeAssociation {
    /** Window matching expression. */
    window: string;
    /** Keystroke sequence for the window. */
    keystrokes: string;
}
/** Auto-type settings for an entry. */
export interface SemanticAutoType {
    /** Whether auto-type is enabled. */
    enabled?: boolean;
    /** Whether data transfer obfuscation is enabled. */
    obfuscated?: boolean;
    /** Default keystroke sequence. */
    defaultSequence: string;
    /** Window-specific sequences. */
    associations: SemanticAutoTypeAssociation[];
}
/** A named entry field and its protection settings. */
export interface SemanticField {
    /** Field name. */
    key: string;
    /** Decoded field value. */
    value: string;
    /** Raw value bytes, when available. */
    bytes?: Uint8Array;
    /** Whether the serialized value is protected. */
    protected: boolean;
    /** Whether in-memory protection is requested. */
    protectInMemory: boolean;
}
/** An entry attachment and its binary reference. */
export interface SemanticBinary {
    /** Attachment name. */
    key: string;
    /** Index into the database binary collection. */
    reference?: number;
    /** Resolved attachment data, when available. */
    data?: Uint8Array;
    /** Whether the attachment is protected. */
    protected: boolean;
}
/** A semantic KeePass entry, including fields and history. */
export interface SemanticEntry {
    /** Entry UUID. */
    id: KeePassUuid;
    /** Entry title. */
    name: string;
    /** User name. */
    username: string;
    /** URL. */
    url: string;
    /** URL override. */
    overrideUrl?: string;
    /** Entry notes. */
    notes: string;
    /** Built-in icon identifier. */
    iconId: number;
    /** Custom icon UUID. */
    customIconId?: KeePassUuid;
    /** Foreground color. */
    foregroundColor?: string;
    /** Background color. */
    backgroundColor?: string;
    /** Whether password quality checking is enabled. */
    qualityCheck?: boolean;
    /** Previous parent group UUID. */
    previousParentGroupId?: KeePassUuid;
    /** Entry tags. */
    tags: string[];
    /** Entry timestamps and usage information. */
    times: SemanticTimes;
    /** Standard and custom string fields. */
    fields: SemanticField[];
    /** Binary attachments. */
    attachments: SemanticBinary[];
    /** Auto-type configuration. */
    autoType: SemanticAutoType;
    /** Entry custom data. */
    customData: SemanticCustomData;
    /** Historical entry versions. */
    history: SemanticEntry[];
}
/** A group containing entries and nested groups. */
export interface SemanticGroup {
    /** Group UUID. */
    id: KeePassUuid;
    /** Group name. */
    name: string;
    /** Group notes. */
    notes: string;
    /** Built-in icon identifier. */
    iconId: number;
    /** Custom icon UUID. */
    customIconId?: KeePassUuid;
    /** Whether the group is expanded. */
    isExpanded: boolean;
    /** Explicit auto-type setting, if set. */
    enableAutoType?: boolean;
    /** Explicit search setting, if set. */
    enableSearching?: boolean;
    /** Default auto-type sequence. */
    defaultAutoTypeSequence: string;
    /** Last top-visible entry UUID. */
    lastTopVisibleEntryId?: KeePassUuid;
    /** Previous parent group UUID. */
    previousParentGroupId?: KeePassUuid;
    /** Group tags. */
    tags: string[];
    /** Group timestamps and usage information. */
    times: SemanticTimes;
    /** Group custom data. */
    customData: SemanticCustomData;
    /** Entries directly in this group. */
    entries: SemanticEntry[];
    /** Nested groups. */
    groups: SemanticGroup[];
}
/** Semantic database metadata and settings. */
export interface SemanticMeta {
    /** Generator application name. */
    generator: string;
    /** Database name. */
    name: string;
    /** Database description. */
    description: string;
    /** Default user name for new entries. */
    defaultUsername: string;
    /** Settings modification time. */
    settingsChanged?: number;
    /** Database name modification time. */
    databaseNameChanged?: number;
    /** Description modification time. */
    databaseDescriptionChanged?: number;
    /** Default user name modification time. */
    defaultUsernameChanged?: number;
    /** Master key modification time. */
    masterKeyChanged?: number;
    /** Maintenance history retention in days. */
    maintenanceHistoryDays: number;
    /** Database color. */
    color?: string;
    /** Recommended master key change interval in days. */
    masterKeyChangeRec: number;
    /** Forced master key change interval in days. */
    masterKeyChangeForce: number;
    /** Whether to force one master key change. */
    masterKeyChangeForceOnce: boolean;
    /** Whether titles should be protected in memory. */
    protectTitle: boolean;
    /** Whether user names should be protected in memory. */
    protectUsername: boolean;
    /** Whether passwords should be protected in memory. */
    protectPassword: boolean;
    /** Whether URLs should be protected in memory. */
    protectUrl: boolean;
    /** Whether notes should be protected in memory. */
    protectNotes: boolean;
    /** Whether memory protection settings were present. */
    memoryProtection: boolean;
    /** Whether the recycle bin is enabled. */
    recycleBinEnabled: boolean;
    /** Recycle bin group UUID. */
    recycleBinUuid?: KeePassUuid;
    /** Recycle bin settings modification time. */
    recycleBinChanged?: number;
    /** Entry templates group UUID. */
    templatesUuid?: KeePassUuid;
    /** Templates group modification time. */
    templatesChanged?: number;
    /** Last selected group UUID. */
    selectedGroupUuid?: KeePassUuid;
    /** Last top-visible group UUID. */
    topVisibleGroupUuid?: KeePassUuid;
    /** Maximum history entries. */
    historyMaxItems?: number;
    /** Maximum history size in bytes. */
    historyMaxSize?: number;
    /** Metadata timestamps. */
    times: SemanticTimes;
    /** Database custom data. */
    customData: SemanticCustomData;
    /** Custom icons. */
    customIcons: SemanticCustomIcon[];
    /** Legacy binary payloads. */
    legacyBinaries: Uint8Array[];
    /** Legacy binaries with identifiers and protection flags. */
    binaries: SemanticLegacyBinary[];
}
/** A legacy XML binary with its original identifier. */
export interface SemanticLegacyBinary {
    /** Legacy binary ID. */
    id: number;
    /** Binary payload. */
    data: Uint8Array;
    /** Whether the binary is protected. */
    protected: boolean;
}
/** A record of a deleted database object. */
export interface SemanticDeletedObject {
    /** Deleted object's UUID. */
    id: KeePassUuid;
    /** Deletion time. */
    deletedAt: number;
}
/** An in-memory semantic KeePass database. */
export interface SemanticDatabase {
    /** Database metadata. */
    meta: SemanticMeta;
    /** Root group. */
    root: SemanticGroup;
    /** Deleted object records. */
    deletedObjects: SemanticDeletedObject[];
    /** Binary payloads addressed by attachment references. */
    binaries: Array<{
        data: Uint8Array;
        protected: boolean;
    }>;
    /** Whether the document can be saved without loss. */
    canSaveLosslessly: boolean;
    /** Unknown XML nodes retained during import. */
    preservedUnknown: XmlNode[];
    /** Expected KDBX header hash, if supplied. */
    expectedHeaderHash?: Uint8Array;
}
/** Options for semantic KeePass XML import. */
export interface SemanticXmlOptions extends XmlParserOptions {
    /** Retain unknown XML nodes; their presence still prevents lossless saving. */
    preserveUnknown?: boolean;
    /** Caller-owned inner random stream for protected values. */
    innerStream?: InnerRandomStream;
    /** Inner stream algorithm identifier, used with innerStreamKey. */
    innerStreamId?: 2 | 3;
    /** Key for constructing the inner random stream. */
    innerStreamKey?: Uint8Array;
    /** Number of stream bytes to consume before parsing. */
    innerStreamOffset?: number;
    /** Binary payloads from the inner header. */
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
    /** Mapping from legacy binary IDs to binary indexes. */
    legacyReferences?: Map<number, number>;
}
/**
 * Parses bounded KeePass XML into a semantic document. Plain XML attachment
 * references default to legacy binary IDs; unknown XML is retained only when
 * `preserveUnknown` is enabled and still blocks lossless export.
 *
 * @param input XML text, UTF-8 bytes, or a byte stream.
 * @param options Limits, cancellation, protected-value stream, and import settings.
 * @returns The semantic database.
 * @throws {KeePassError} With `KEEPASS_MALFORMED` for invalid XML, UTF-8 or values;
 * `KEEPASS_UNSUPPORTED` for unsupported XML or protected values without a stream;
 * `KEEPASS_LIMIT` for exceeded limits; or `KEEPASS_CANCELLED` on cancellation.
 * @throws {TypeError} If an input stream cannot be read.
 * @example
 * ```ts
 * import { importXml } from "@neotales/keepass";
 * const db = await importXml('<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID></Group></Root></KeePassFile>');
 * ```
 */
export declare function importXml(input: Uint8Array | string | ReadableStream<Uint8Array>, options?: SemanticXmlOptions): Promise<SemanticDatabase>;
/**
 * Parses KeePass XML into a semantic database, as an alias of importXml.
 *
 * @param input XML text, UTF-8 bytes, or a byte stream.
 * @param options Limits, cancellation, protected-value stream, and import settings.
 * @returns The semantic database.
 * @throws {KeePassError} For malformed or unsupported input, exceeded limits, or cancellation.
 * @throws {TypeError} If an input stream cannot be read.
 * @example
 * ```ts
 * import { parseSemanticXml } from "@neotales/keepass";
 * const db = await parseSemanticXml('<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID></Group></Root></KeePassFile>');
 * ```
 */
export declare function parseSemanticXml(input: Uint8Array | string | ReadableStream<Uint8Array>, options?: SemanticXmlOptions): Promise<SemanticDatabase>;
/**
 * Converts a parsed XML document into a semantic database.
 *
 * @param document Parsed XML document.
 * @param options Limits, cancellation, protected-value stream, and import settings.
 * @returns The semantic database.
 * @throws {KeePassError} With `KEEPASS_MALFORMED` for invalid values or stream offset;
 * `KEEPASS_UNSUPPORTED` for unsupported features or missing protected-value stream;
 * `KEEPASS_LIMIT` for exceeded limits; or `KEEPASS_CANCELLED` on cancellation.
 * @example
 * ```ts
 * import { parseSemanticDocument, type XmlDocument } from "@neotales/keepass";
 * declare const document: XmlDocument;
 * const db = await parseSemanticDocument(document);
 * ```
 */
export declare function parseSemanticDocument(document: XmlDocument, options?: SemanticXmlOptions): Promise<SemanticDatabase>;
/**
 * Exports semantic data as plain KeePass XML, never an encrypted KDBX file.
 * Refuses unknown/lossy input and protected fields or binaries.
 *
 * @param database Semantic database to serialize.
 * @returns UTF-8 XML bytes.
 * @throws {KeePassError} With `KEEPASS_UNSUPPORTED` for lossy data, protected values,
 * unresolved attachments, or metadata that cannot be represented.
 * @example
 * ```ts
 * import { exportXml, type SemanticDatabase } from "@neotales/keepass";
 * declare const database: SemanticDatabase;
 * const xml = exportXml(database);
 * ```
 */
export declare function exportXml(database: SemanticDatabase): Uint8Array;
/**
 * Serializes a semantic database as plain UTF-8 KeePass XML.
 *
 * @param database Semantic database to serialize.
 * @returns UTF-8 XML bytes.
 * @throws {KeePassError} With `KEEPASS_UNSUPPORTED` for lossy data, protected values,
 * unresolved attachments, or metadata that cannot be represented.
 * @example
 * ```ts
 * import { exportSemanticXml, type SemanticDatabase } from "@neotales/keepass";
 * declare const database: SemanticDatabase;
 * const xml = exportSemanticXml(database);
 * ```
 */
export declare function exportSemanticXml(database: SemanticDatabase): Uint8Array;
/**
 * Serializes a validated semantic document for an encrypted KDBX payload.
 * Protected values are transformed in XML traversal order using the supplied
 * caller-owned inner stream. This is internal codec support; plain export
 * remains fail-closed and does not accept a stream.
 *
 * @param database Semantic database to serialize.
 * @param protectedStream Caller-owned stream for protected values.
 * @param binaryStorage Location used for binary payloads.
 * @returns UTF-8 XML bytes for the encrypted payload.
 * @throws {KeePassError} With `KEEPASS_UNSUPPORTED` for lossy data, unresolved
 * attachments, or metadata that cannot be represented.
 * @example
 * ```ts
 * import { exportXml, type SemanticDatabase } from "@neotales/keepass";
 * declare const database: SemanticDatabase;
 * const xml = exportXml(database);
 * ```
 */
export declare function writeEncryptedSemanticXml(database: SemanticDatabase, protectedStream: InnerRandomStream, binaryStorage: "legacy-xml" | "inner-header"): Uint8Array;
