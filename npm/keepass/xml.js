import { utf8Encode } from "./text.js";
import { cancelled, malformed, unsupported } from "./errors.js";
import { resolveLimits } from "./limits.js";
import { bytesToBase64, KeePassUuid } from "./primitives.js";
import { createInnerStream } from "./inner_stream.js";
import { parseXml, parseXmlStream, } from "./xml/parser.js";
import { formatKdbxTimestamp, toKeePassTimestamp } from "./xml/time.js";
import { analyzeXmlExtensions } from "./xml/extension_policy.js";
import { parseMetaXml } from "./xml/meta_codec.js";
import { parseTreeXml } from "./xml/tree_codec.js";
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
export async function importXml(input, options = {}) {
    let document;
    if (typeof input === "string" || input instanceof Uint8Array) {
        document = await parseXml(input, {
            ...options,
            expectedRoot: "KeePassFile",
        });
    }
    else {
        document = await parseXmlStream(input, {
            ...options,
            expectedRoot: "KeePassFile",
        });
    }
    return await parseSemanticDocument(document, options);
}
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
export async function parseSemanticXml(input, options = {}) {
    return await importXml(input, options);
}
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
export async function parseSemanticDocument(document, options = {}) {
    const limits = resolveLimits(options.limits);
    const report = analyzeXmlExtensions(document.root, {
        preserveUnknown: options.preserveUnknown,
    });
    let stream = options.innerStream;
    let ownsStream = false;
    if (stream === undefined && options.innerStreamId !== undefined &&
        options.innerStreamKey !== undefined) {
        stream = createInnerStream(options.innerStreamId, options.innerStreamKey);
        ownsStream = true;
    }
    if (stream === undefined && containsProtected(document.root)) {
        throw unsupported("protected XML requires an inner random stream");
    }
    if (stream === undefined) {
        stream = createInnerStream(2, new Uint8Array(64));
        ownsStream = true;
    }
    advanceStream(stream, options.innerStreamOffset ?? 0, options.signal);
    const context = {
        stream,
        streamOffset: options.innerStreamOffset ?? 0,
        binaries: options.innerBinaries?.map((binary) => ({
            data: Uint8Array.from(binary.data),
            protected: binary.protected,
        })) ?? [],
        legacyReferences: options.legacyReferences ?? new Map(),
        legacyBinaryReferences: options.legacyBinaryReferences ?? true,
        limits,
        signal: options.signal,
    };
    try {
        const meta = document.root.child("Meta") === undefined
            ? emptyMeta()
            : await parseMetaXml(document.root.child("Meta"), context);
        const rootNode = document.root.child("Root")?.child("Group");
        if (rootNode === undefined) {
            throw malformed("KDBX XML Root is missing Group");
        }
        const root = await parseTreeXml(rootNode, context);
        const deleted = document.root.child("Root")?.child("DeletedObjects")?.childrenNamed("DeletedObject").map((node) => ({
            id: uuid(node, "UUID"),
            deletedAt: requiredTimestamp(node, "DeletionTime"),
        })) ?? [];
        return {
            meta,
            root,
            deletedObjects: deleted,
            binaries: context.binaries,
            canSaveLosslessly: !report.losslessSaveBlocked,
            preservedUnknown: report.preservedUnknown,
        };
    }
    finally {
        if (ownsStream) {
            stream.dispose();
        }
    }
}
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
export function exportXml(database) {
    if (!database.canSaveLosslessly) {
        throw unsupported("XML document cannot be saved losslessly");
    }
    return exportSemanticXml(database);
}
function advanceStream(stream, offset, signal) {
    if (!Number.isSafeInteger(offset) || offset < 0) {
        throw malformed("invalid inner stream offset");
    }
    let remaining = offset;
    while (remaining > 0) {
        if (signal?.aborted) {
            throw cancelled();
        }
        const length = Math.min(64 * 1024, remaining);
        stream.transform(new Uint8Array(length));
        remaining -= length;
    }
}
function containsProtected(node) {
    for (const [name, value] of node.attributes) {
        if (name === "Protected" &&
            (value === "True" || value === "true" || value === "1")) {
            return true;
        }
    }
    return node.children.some((child) => containsProtected(child));
}
function emptyMeta() {
    return {
        generator: "",
        name: "",
        description: "",
        defaultUsername: "",
        maintenanceHistoryDays: 365,
        masterKeyChangeRec: -1,
        masterKeyChangeForce: -1,
        masterKeyChangeForceOnce: false,
        protectTitle: false,
        protectUsername: false,
        protectPassword: false,
        protectUrl: false,
        protectNotes: false,
        memoryProtection: false,
        recycleBinEnabled: true,
        times: {},
        customData: { items: [] },
        customIcons: [],
        legacyBinaries: [],
        binaries: [],
    };
}
function uuid(node, name) {
    const value = node.child(name)?.text;
    if (value === undefined || value.length === 0) {
        throw malformed(`missing XML UUID ${name}`);
    }
    return KeePassUuid.fromBase64(value);
}
function requiredTimestamp(node, name) {
    const value = node.child(name)?.text;
    if (value === undefined) {
        throw malformed(`missing XML timestamp ${name}`);
    }
    return parseXmlTimestampValue(value);
}
function parseXmlTimestampValue(value) {
    return parseTimestamp(value);
}
function parseTimestamp(value) {
    return toKeePassTimestamp(value);
}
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
export function exportSemanticXml(database) {
    return writeSemanticXml(database, {
        binaryStorage: "legacy-xml",
        binaryCount: database.binaries.length ||
            database.meta.legacyBinaries.length,
    });
}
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
export function writeEncryptedSemanticXml(database, protectedStream, binaryStorage) {
    return writeSemanticXml(database, {
        protectedStream,
        binaryStorage,
        binaryCount: database.binaries.length ||
            database.meta.legacyBinaries.length,
    });
}
function writeSemanticXml(database, context) {
    if (!database.canSaveLosslessly) {
        throw unsupported("XML document cannot be saved losslessly");
    }
    if (!isDefaultMetaTimes(database.meta.times)) {
        throw unsupported("non-default Meta/Times cannot be represented by standard KeePass XML");
    }
    if (context.protectedStream === undefined && (database.binaries.some((binary) => binary.protected) ||
        containsProtectedEntry(database.root))) {
        throw unsupported("plain XML cannot represent protected values");
    }
    const output = [
        '<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta>',
    ];
    const meta = database.meta;
    element(output, "Generator", meta.generator);
    element(output, "DatabaseName", meta.name);
    element(output, "DatabaseDescription", meta.description);
    element(output, "DefaultUserName", meta.defaultUsername);
    optionalTime(output, "SettingsChanged", meta.settingsChanged);
    optionalTime(output, "DatabaseNameChanged", meta.databaseNameChanged);
    optionalTime(output, "DatabaseDescriptionChanged", meta.databaseDescriptionChanged);
    optionalTime(output, "DefaultUserNameChanged", meta.defaultUsernameChanged);
    optionalTime(output, "MasterKeyChanged", meta.masterKeyChanged);
    element(output, "MaintenanceHistoryDays", String(meta.maintenanceHistoryDays));
    if (meta.color !== undefined) {
        element(output, "Color", meta.color);
    }
    element(output, "MasterKeyChangeRec", String(meta.masterKeyChangeRec));
    element(output, "MasterKeyChangeForce", String(meta.masterKeyChangeForce));
    element(output, "MasterKeyChangeForceOnce", meta.masterKeyChangeForceOnce ? "True" : "False");
    if (meta.memoryProtection || meta.protectTitle || meta.protectUsername ||
        meta.protectPassword ||
        meta.protectUrl || meta.protectNotes) {
        output.push("<MemoryProtection>");
        element(output, "ProtectTitle", String(meta.protectTitle));
        element(output, "ProtectUserName", String(meta.protectUsername));
        element(output, "ProtectPassword", String(meta.protectPassword));
        element(output, "ProtectURL", String(meta.protectUrl));
        element(output, "ProtectNotes", String(meta.protectNotes));
        output.push("</MemoryProtection>");
    }
    element(output, "RecycleBinEnabled", meta.recycleBinEnabled ? "True" : "False");
    if (meta.recycleBinUuid !== undefined) {
        element(output, "RecycleBinUUID", meta.recycleBinUuid.toBase64());
    }
    optionalTime(output, "RecycleBinChanged", meta.recycleBinChanged);
    if (meta.templatesUuid !== undefined) {
        element(output, "EntryTemplatesGroup", meta.templatesUuid.toBase64());
    }
    optionalTime(output, "EntryTemplatesGroupChanged", meta.templatesChanged);
    if (meta.selectedGroupUuid !== undefined) {
        element(output, "LastSelectedGroup", meta.selectedGroupUuid.toBase64());
    }
    if (meta.topVisibleGroupUuid !== undefined) {
        element(output, "LastTopVisibleGroup", meta.topVisibleGroupUuid.toBase64());
    }
    if (meta.historyMaxItems !== undefined) {
        element(output, "HistoryMaxItems", String(meta.historyMaxItems));
    }
    if (meta.historyMaxSize !== undefined) {
        element(output, "HistoryMaxSize", String(meta.historyMaxSize));
    }
    if (meta.customIcons.length > 0) {
        output.push("<CustomIcons>");
        for (const icon of meta.customIcons) {
            output.push("<Icon>");
            element(output, "UUID", icon.id.toBase64());
            element(output, "Data", bytesToBase64(icon.data));
            if (icon.name !== undefined) {
                element(output, "Name", icon.name);
            }
            optionalTime(output, "LastModificationTime", icon.lastModification);
            output.push("</Icon>");
        }
        output.push("</CustomIcons>");
    }
    if (meta.customData.items.length > 0) {
        writeCustomData(output, meta.customData, true);
    }
    const binaries = database.binaries.length > 0
        ? database.binaries
        : meta.legacyBinaries.map((data) => ({ data, protected: false }));
    if (context.binaryStorage === "legacy-xml" && binaries.length > 0) {
        output.push("<Binaries>");
        for (let index = 0; index < binaries.length; index++) {
            const binary = binaries[index];
            const payload = binary.data.slice();
            if (binary.protected) {
                if (context.protectedStream === undefined) {
                    throw unsupported("protected binary requires encrypted XML serialization");
                }
                context.protectedStream.transform(payload);
            }
            output.push(`<Binary ID="${index}" Compressed="False"${binary.protected ? ' Protected="True"' : ""}>${bytesToBase64(payload)}</Binary>`);
            payload.fill(0);
        }
        output.push("</Binaries>");
    }
    output.push("</Meta><Root>");
    writeGroup(output, database.root, context);
    if (database.deletedObjects.length > 0) {
        output.push("<DeletedObjects>");
        for (const deleted of database.deletedObjects) {
            output.push("<DeletedObject>");
            element(output, "UUID", deleted.id.toBase64());
            element(output, "DeletionTime", formatKdbxTimestamp(deleted.deletedAt));
            output.push("</DeletedObject>");
        }
        output.push("</DeletedObjects>");
    }
    output.push("</Root></KeePassFile>");
    return utf8Encode(output.join(""));
}
function isDefaultMetaTimes(times) {
    return (times.created === undefined || times.created === 0) &&
        (times.modified === undefined || times.modified === 0) &&
        (times.accessed === undefined || times.accessed === 0) &&
        (times.expires === undefined || times.expires === 0) &&
        (times.expiresEnabled === undefined || times.expiresEnabled === false) &&
        (times.usageCount === undefined || times.usageCount === 0) &&
        (times.locationChanged === undefined || times.locationChanged === 0);
}
function writeGroup(output, group, context) {
    output.push("<Group>");
    element(output, "UUID", group.id.toBase64());
    element(output, "Name", group.name);
    element(output, "Notes", group.notes);
    element(output, "IconID", String(group.iconId));
    if (group.customIconId !== undefined) {
        element(output, "CustomIconUUID", group.customIconId.toBase64());
    }
    writeTimes(output, group.times);
    element(output, "IsExpanded", group.isExpanded ? "True" : "False");
    if (group.defaultAutoTypeSequence.length > 0) {
        element(output, "DefaultAutoTypeSequence", group.defaultAutoTypeSequence);
    }
    if (group.enableAutoType !== undefined) {
        element(output, "EnableAutoType", group.enableAutoType ? "True" : "False");
    }
    if (group.enableSearching !== undefined) {
        element(output, "EnableSearching", group.enableSearching ? "True" : "False");
    }
    if (group.lastTopVisibleEntryId !== undefined) {
        element(output, "LastTopVisibleEntry", group.lastTopVisibleEntryId.toBase64());
    }
    if (group.previousParentGroupId !== undefined) {
        element(output, "PreviousParentGroup", group.previousParentGroupId.toBase64());
    }
    if (group.tags.length > 0) {
        element(output, "Tags", group.tags.join(";"));
    }
    writeCustomData(output, group.customData, false);
    for (const entry of group.entries) {
        writeEntry(output, entry, context);
    }
    for (const child of group.groups) {
        writeGroup(output, child, context);
    }
    output.push("</Group>");
}
function writeEntry(output, entry, context) {
    output.push("<Entry>");
    element(output, "UUID", entry.id.toBase64());
    element(output, "IconID", String(entry.iconId));
    if (entry.customIconId !== undefined) {
        element(output, "CustomIconUUID", entry.customIconId.toBase64());
    }
    if (entry.foregroundColor !== undefined) {
        element(output, "ForegroundColor", entry.foregroundColor);
    }
    if (entry.backgroundColor !== undefined) {
        element(output, "BackgroundColor", entry.backgroundColor);
    }
    if (entry.overrideUrl !== undefined) {
        element(output, "OverrideURL", entry.overrideUrl);
    }
    if (entry.qualityCheck !== undefined) {
        element(output, "QualityCheck", entry.qualityCheck ? "True" : "False");
    }
    if (entry.tags.length > 0) {
        element(output, "Tags", entry.tags.join(";"));
    }
    if (entry.previousParentGroupId !== undefined) {
        element(output, "PreviousParentGroup", entry.previousParentGroupId.toBase64());
    }
    writeTimes(output, entry.times);
    writeStandardField(output, entry, "Title", entry.name, true, context);
    writeStandardField(output, entry, "UserName", entry.username, false, context);
    writeStandardField(output, entry, "URL", entry.url, false, context);
    writeStandardField(output, entry, "Password", "", false, context);
    writeStandardField(output, entry, "Notes", entry.notes, false, context);
    for (const field of entry.fields) {
        if (["Title", "UserName", "URL", "Password", "Notes"].includes(field.key)) {
            continue;
        }
        writeField(output, field, context);
    }
    for (const attachment of entry.attachments) {
        if (attachment.reference === undefined ||
            !Number.isSafeInteger(attachment.reference) || attachment.reference < 0 ||
            attachment.reference >= context.binaryCount ||
            (attachment.protected && context.protectedStream === undefined)) {
            throw unsupported("plain XML requires resolved binary references");
        }
        output.push("<Binary>");
        element(output, "Key", attachment.key);
        output.push(`<Value Ref="${attachment.reference}"/>`);
        output.push("</Binary>");
    }
    const auto = entry.autoType;
    if (auto.enabled !== undefined || auto.obfuscated !== undefined ||
        auto.defaultSequence.length > 0 || auto.associations.length > 0) {
        output.push("<AutoType>");
        if (auto.enabled !== undefined) {
            element(output, "Enabled", auto.enabled ? "True" : "False");
        }
        if (auto.obfuscated !== undefined) {
            element(output, "DataTransferObfuscation", auto.obfuscated ? "1" : "0");
        }
        if (auto.defaultSequence.length > 0) {
            element(output, "DefaultSequence", auto.defaultSequence);
        }
        for (const association of auto.associations) {
            output.push("<Association>");
            element(output, "Window", association.window);
            element(output, "KeystrokeSequence", association.keystrokes);
            output.push("</Association>");
        }
        output.push("</AutoType>");
    }
    writeCustomData(output, entry.customData, false);
    if (entry.history.length > 0) {
        output.push("<History>");
        for (const history of entry.history) {
            writeEntry(output, history, context);
        }
        output.push("</History>");
    }
    output.push("</Entry>");
}
function writeStandardField(output, entry, key, fallback, always, context) {
    const field = entry.fields.find((candidate) => candidate.key === key);
    if (field !== undefined) {
        writeField(output, field, context);
    }
    else if (always || fallback.length > 0) {
        writeField(output, {
            key,
            value: fallback,
            protected: false,
            protectInMemory: false,
        }, context);
    }
}
function writeField(output, field, context) {
    if (field.protected && context?.protectedStream === undefined) {
        throw unsupported("plain XML cannot represent protected values");
    }
    output.push("<String>");
    element(output, "Key", field.key);
    if (field.protected) {
        const encrypted = (field.bytes ?? utf8Encode(field.value))
            .slice();
        context.protectedStream.transform(encrypted);
        output.push(`<Value Protected="True" ProtectInMemory="${field.protectInMemory}">${bytesToBase64(encrypted)}</Value></String>`);
        encrypted.fill(0);
        return;
    }
    const protectInMemory = field.protectInMemory
        ? ' ProtectInMemory="True"'
        : "";
    output.push(`<Value${protectInMemory}>${escapeXml(field.value)}</Value></String>`);
}
function writeTimes(output, times) {
    const values = [
        ["CreationTime", times.created],
        ["LastModificationTime", times.modified],
        ["LastAccessTime", times.accessed],
        ["ExpiryTime", times.expires],
        ["LocationChanged", times.locationChanged],
    ];
    if (values.every(([, value]) => value === undefined) &&
        times.expiresEnabled === undefined &&
        times.usageCount === undefined) {
        return;
    }
    output.push("<Times>");
    for (const [name, value] of values) {
        optionalTime(output, name, value);
    }
    if (times.expiresEnabled !== undefined) {
        element(output, "Expires", times.expiresEnabled ? "True" : "False");
    }
    if (times.usageCount !== undefined) {
        element(output, "UsageCount", String(times.usageCount));
    }
    output.push("</Times>");
}
function writeCustomData(output, data, timestamps) {
    if (data.items.length === 0) {
        return;
    }
    output.push("<CustomData>");
    for (const item of data.items) {
        output.push("<Item>");
        element(output, "Key", item.key);
        element(output, "Value", item.value);
        if (timestamps) {
            optionalTime(output, "LastModificationTime", item.lastModification);
        }
        output.push("</Item>");
    }
    output.push("</CustomData>");
}
function optionalTime(output, name, value) {
    if (value !== undefined) {
        element(output, name, formatKdbxTimestamp(value));
    }
}
function element(output, name, value) {
    output.push(`<${name}>${escapeXml(value)}</${name}>`);
}
function containsProtectedEntry(group) {
    return group.entries.some((entry) => entry.fields.some((field) => field.protected) ||
        entry.attachments.some((attachment) => attachment.protected) ||
        entry.history.some((history) => history.fields.some((field) => field.protected) ||
            history.attachments.some((attachment) => attachment.protected) ||
            history.history.length > 0 && containsProtectedHistory(history))) || group.groups.some((child) => containsProtectedEntry(child));
}
function containsProtectedHistory(entry) {
    return entry.history.some((history) => history.fields.some((field) => field.protected) ||
        history.attachments.some((attachment) => attachment.protected) ||
        containsProtectedHistory(history));
}
function escapeXml(value) {
    return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&apos;");
}
