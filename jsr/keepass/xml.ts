import { utf8Encode } from "./text.ts";
import { cancelled, malformed, unsupported } from "./errors.ts";
import { DEFAULT_LIMITS } from "./limits.ts";
import { bytesToBase64, KeePassUuid } from "./primitives.ts";
import { createInnerStream, type InnerRandomStream } from "./inner_stream.ts";
import {
  parseXml,
  parseXmlStream,
  type XmlParserOptions,
} from "./xml/parser.ts";
import { formatKdbxTimestamp, toKeePassTimestamp } from "./xml/time.ts";
import { analyzeXmlExtensions } from "./xml/extension_policy.ts";
import type { XmlDocument, XmlNode } from "./xml/ast.ts";
import { type LegacyBinaryContext, parseMetaXml } from "./xml/meta_codec.ts";
import { parseTreeXml } from "./xml/tree_codec.ts";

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
  binaries: Array<{ data: Uint8Array; protected: boolean }>;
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
  innerBinaries?: Array<{ data: Uint8Array; protected: boolean }>;
  /**
   * Interpret XML `Binary Value Ref` numbers as legacy `<Meta><Binaries>`
   * `ID` values. Plain XML import defaults to `true`; KDBX4 inner-header
   * payloads use positional indexes and must pass `false`.
   */
  legacyBinaryReferences?: boolean;
  legacyReferences?: Map<number, number>;
}

interface XmlWriteContext {
  readonly protectedStream?: InnerRandomStream;
  readonly binaryStorage: "legacy-xml" | "inner-header";
  readonly binaryCount: number;
}

/**
 * Parses bounded KeePass XML into a semantic document. Plain XML attachment
 * references default to legacy binary IDs; unknown XML is retained only when
 * `preserveUnknown` is enabled and still blocks lossless export.
 */
export async function importXml(
  input: Uint8Array | string | ReadableStream<Uint8Array>,
  options: SemanticXmlOptions = {},
): Promise<SemanticDatabase> {
  let document: XmlDocument;
  if (typeof input === "string" || input instanceof Uint8Array) {
    document = await parseXml(input, {
      ...options,
      expectedRoot: "KeePassFile",
    });
  } else {
    document = await parseXmlStream(input, {
      ...options,
      expectedRoot: "KeePassFile",
    });
  }
  return await parseSemanticDocument(document, options);
}

export async function parseSemanticXml(
  input: Uint8Array | string | ReadableStream<Uint8Array>,
  options: SemanticXmlOptions = {},
): Promise<SemanticDatabase> {
  return await importXml(input, options);
}

export async function parseSemanticDocument(
  document: XmlDocument,
  options: SemanticXmlOptions = {},
): Promise<SemanticDatabase> {
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const report = analyzeXmlExtensions(document.root, {
    preserveUnknown: options.preserveUnknown,
  });
  let stream = options.innerStream;
  let ownsStream = false;
  if (
    stream === undefined && options.innerStreamId !== undefined &&
    options.innerStreamKey !== undefined
  ) {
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
  const context: LegacyBinaryContext = {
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
      : await parseMetaXml(document.root.child("Meta")!, context);
    const rootNode = document.root.child("Root")?.child("Group");
    if (rootNode === undefined) {
      throw malformed("KDBX XML Root is missing Group");
    }
    const root = await parseTreeXml(rootNode, context);
    const deleted =
      document.root.child("Root")?.child("DeletedObjects")?.childrenNamed(
        "DeletedObject",
      ).map((
        node,
      ) => ({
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
  } finally {
    if (ownsStream) {
      stream.dispose();
    }
  }
}

/**
 * Exports semantic data as plain KeePass XML, never an encrypted KDBX file.
 * Refuses unknown/lossy input and protected fields or binaries.
 */
export function exportXml(database: SemanticDatabase): Uint8Array {
  if (!database.canSaveLosslessly) {
    throw unsupported("XML document cannot be saved losslessly");
  }
  return exportSemanticXml(database);
}

function advanceStream(
  stream: InnerRandomStream,
  offset: number,
  signal?: AbortSignal,
): void {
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

function containsProtected(node: XmlNode): boolean {
  for (const [name, value] of node.attributes) {
    if (
      name === "Protected" &&
      (value === "True" || value === "true" || value === "1")
    ) {
      return true;
    }
  }
  return node.children.some((child) => containsProtected(child));
}

function emptyMeta(): SemanticMeta {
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

function uuid(node: XmlNode, name: string): KeePassUuid {
  const value = node.child(name)?.text;
  if (value === undefined || value.length === 0) {
    throw malformed(`missing XML UUID ${name}`);
  }
  return KeePassUuid.fromBase64(value);
}

function requiredTimestamp(node: XmlNode, name: string): number {
  const value = node.child(name)?.text;
  if (value === undefined) {
    throw malformed(`missing XML timestamp ${name}`);
  }
  return parseXmlTimestampValue(value);
}

function parseXmlTimestampValue(value: string): number {
  return parseTimestamp(value);
}

function parseTimestamp(value: string): number {
  return toKeePassTimestamp(value);
}

export function exportSemanticXml(database: SemanticDatabase): Uint8Array {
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
 */
export function writeEncryptedSemanticXml(
  database: SemanticDatabase,
  protectedStream: InnerRandomStream,
  binaryStorage: "legacy-xml" | "inner-header",
): Uint8Array {
  return writeSemanticXml(database, {
    protectedStream,
    binaryStorage,
    binaryCount: database.binaries.length ||
      database.meta.legacyBinaries.length,
  });
}

function writeSemanticXml(
  database: SemanticDatabase,
  context: XmlWriteContext,
): Uint8Array {
  if (!database.canSaveLosslessly) {
    throw unsupported("XML document cannot be saved losslessly");
  }
  if (!isDefaultMetaTimes(database.meta.times)) {
    throw unsupported(
      "non-default Meta/Times cannot be represented by standard KeePass XML",
    );
  }
  if (
    context.protectedStream === undefined && (
      database.binaries.some((binary) => binary.protected) ||
      containsProtectedEntry(database.root)
    )
  ) {
    throw unsupported("plain XML cannot represent protected values");
  }
  const output: string[] = [
    '<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta>',
  ];
  const meta = database.meta;
  element(output, "Generator", meta.generator);
  element(output, "DatabaseName", meta.name);
  element(output, "DatabaseDescription", meta.description);
  element(output, "DefaultUserName", meta.defaultUsername);
  optionalTime(output, "SettingsChanged", meta.settingsChanged);
  optionalTime(output, "DatabaseNameChanged", meta.databaseNameChanged);
  optionalTime(
    output,
    "DatabaseDescriptionChanged",
    meta.databaseDescriptionChanged,
  );
  optionalTime(output, "DefaultUserNameChanged", meta.defaultUsernameChanged);
  optionalTime(output, "MasterKeyChanged", meta.masterKeyChanged);
  element(
    output,
    "MaintenanceHistoryDays",
    String(meta.maintenanceHistoryDays),
  );
  if (meta.color !== undefined) {
    element(output, "Color", meta.color);
  }
  element(output, "MasterKeyChangeRec", String(meta.masterKeyChangeRec));
  element(output, "MasterKeyChangeForce", String(meta.masterKeyChangeForce));
  element(
    output,
    "MasterKeyChangeForceOnce",
    meta.masterKeyChangeForceOnce ? "True" : "False",
  );
  if (
    meta.memoryProtection || meta.protectTitle || meta.protectUsername ||
    meta.protectPassword ||
    meta.protectUrl || meta.protectNotes
  ) {
    output.push("<MemoryProtection>");
    element(output, "ProtectTitle", String(meta.protectTitle));
    element(output, "ProtectUserName", String(meta.protectUsername));
    element(output, "ProtectPassword", String(meta.protectPassword));
    element(output, "ProtectURL", String(meta.protectUrl));
    element(output, "ProtectNotes", String(meta.protectNotes));
    output.push("</MemoryProtection>");
  }
  element(
    output,
    "RecycleBinEnabled",
    meta.recycleBinEnabled ? "True" : "False",
  );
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
          throw unsupported(
            "protected binary requires encrypted XML serialization",
          );
        }
        context.protectedStream.transform(payload);
      }
      output.push(
        `<Binary ID="${index}" Compressed="False"${
          binary.protected ? ' Protected="True"' : ""
        }>${bytesToBase64(payload)}</Binary>`,
      );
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

function isDefaultMetaTimes(times: SemanticTimes): boolean {
  return (times.created === undefined || times.created === 0) &&
    (times.modified === undefined || times.modified === 0) &&
    (times.accessed === undefined || times.accessed === 0) &&
    (times.expires === undefined || times.expires === 0) &&
    (times.expiresEnabled === undefined || times.expiresEnabled === false) &&
    (times.usageCount === undefined || times.usageCount === 0) &&
    (times.locationChanged === undefined || times.locationChanged === 0);
}

function writeGroup(
  output: string[],
  group: SemanticGroup,
  context: XmlWriteContext,
): void {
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
    element(
      output,
      "EnableSearching",
      group.enableSearching ? "True" : "False",
    );
  }
  if (group.lastTopVisibleEntryId !== undefined) {
    element(
      output,
      "LastTopVisibleEntry",
      group.lastTopVisibleEntryId.toBase64(),
    );
  }
  if (group.previousParentGroupId !== undefined) {
    element(
      output,
      "PreviousParentGroup",
      group.previousParentGroupId.toBase64(),
    );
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

function writeEntry(
  output: string[],
  entry: SemanticEntry,
  context: XmlWriteContext,
): void {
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
    element(
      output,
      "PreviousParentGroup",
      entry.previousParentGroupId.toBase64(),
    );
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
    if (
      attachment.reference === undefined ||
      !Number.isSafeInteger(attachment.reference) || attachment.reference < 0 ||
      attachment.reference >= context.binaryCount ||
      (attachment.protected && context.protectedStream === undefined)
    ) {
      throw unsupported("plain XML requires resolved binary references");
    }
    output.push("<Binary>");
    element(output, "Key", attachment.key);
    output.push(`<Value Ref="${attachment.reference}"/>`);
    output.push("</Binary>");
  }
  const auto = entry.autoType;
  if (
    auto.enabled !== undefined || auto.obfuscated !== undefined ||
    auto.defaultSequence.length > 0 || auto.associations.length > 0
  ) {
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

function writeStandardField(
  output: string[],
  entry: SemanticEntry,
  key: string,
  fallback: string,
  always: boolean,
  context: XmlWriteContext,
): void {
  const field = entry.fields.find((candidate) => candidate.key === key);
  if (field !== undefined) {
    writeField(output, field, context);
  } else if (always || fallback.length > 0) {
    writeField(output, {
      key,
      value: fallback,
      protected: false,
      protectInMemory: false,
    }, context);
  }
}

function writeField(
  output: string[],
  field: SemanticField,
  context?: XmlWriteContext,
): void {
  if (field.protected && context?.protectedStream === undefined) {
    throw unsupported("plain XML cannot represent protected values");
  }
  output.push("<String>");
  element(output, "Key", field.key);
  if (field.protected) {
    const encrypted = (field.bytes ?? utf8Encode(field.value))
      .slice();
    context!.protectedStream!.transform(encrypted);
    output.push(
      `<Value Protected="True" ProtectInMemory="${field.protectInMemory}">${
        bytesToBase64(encrypted)
      }</Value></String>`,
    );
    encrypted.fill(0);
    return;
  }
  const protectInMemory = field.protectInMemory
    ? ' ProtectInMemory="True"'
    : "";
  output.push(
    `<Value${protectInMemory}>${escapeXml(field.value)}</Value></String>`,
  );
}

function writeTimes(output: string[], times: SemanticTimes): void {
  const values: Array<[string, number | undefined]> = [
    ["CreationTime", times.created],
    ["LastModificationTime", times.modified],
    ["LastAccessTime", times.accessed],
    ["ExpiryTime", times.expires],
    ["LocationChanged", times.locationChanged],
  ];
  if (
    values.every(([, value]) => value === undefined) &&
    times.expiresEnabled === undefined &&
    times.usageCount === undefined
  ) {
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

function writeCustomData(
  output: string[],
  data: SemanticCustomData,
  timestamps: boolean,
): void {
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

function optionalTime(
  output: string[],
  name: string,
  value: number | undefined,
): void {
  if (value !== undefined) {
    element(output, name, formatKdbxTimestamp(value));
  }
}

function element(output: string[], name: string, value: string): void {
  output.push(`<${name}>${escapeXml(value)}</${name}>`);
}

function containsProtectedEntry(group: SemanticGroup): boolean {
  return group.entries.some((entry) =>
    entry.fields.some((field) => field.protected) ||
    entry.attachments.some((attachment) => attachment.protected) ||
    entry.history.some((history) =>
      history.fields.some((field) => field.protected) ||
      history.attachments.some((attachment) => attachment.protected) ||
      history.history.length > 0 && containsProtectedHistory(history)
    )
  ) || group.groups.some((child) => containsProtectedEntry(child));
}

function containsProtectedHistory(entry: SemanticEntry): boolean {
  return entry.history.some((history) =>
    history.fields.some((field) => field.protected) ||
    history.attachments.some((attachment) => attachment.protected) ||
    containsProtectedHistory(history)
  );
}

function escapeXml(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(
    ">",
    "&gt;",
  ).replaceAll(
    '"',
    "&quot;",
  ).replaceAll("'", "&apos;");
}
