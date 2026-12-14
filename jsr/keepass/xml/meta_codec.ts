import { cancelled, malformed, resourceLimit, unsupported } from "../errors.ts";
import { decompressGzipBounded } from "../compression.ts";
import { base64ToBytes, KeePassUuid } from "../primitives.ts";
import { type KeePassLimits } from "../limits.ts";
import type { InnerRandomStream } from "../inner_stream.ts";
import type { XmlNode } from "./ast.ts";
import { toKeePassTimestamp } from "./time.ts";
import type {
  SemanticCustomData,
  SemanticCustomIcon,
  SemanticMeta,
  SemanticTimes,
} from "../xml.ts";

export interface LegacyBinaryContext {
  stream: InnerRandomStream;
  streamOffset: number;
  binaries: Array<{ data: Uint8Array; protected: boolean }>;
  /** Cumulative decoded binary bytes tracked incrementally (O(1) per add). */
  totalBinaryBytes?: number;
  /** Entries (including history snapshots) seen so far during parsing; checked against `limits.maxEntries` on every entry. */
  entryCount?: number;
  legacyReferences: Map<number, number>;
  legacyBinaryReferences: boolean;
  limits: KeePassLimits;
  signal?: AbortSignal;
}

export async function parseMetaXml(
  node: XmlNode,
  context: LegacyBinaryContext,
): Promise<SemanticMeta> {
  const memory = node.child("MemoryProtection");
  const times = node.child("Times");
  const meta: SemanticMeta = {
    generator: text(node, "Generator") ?? "",
    name: text(node, "DatabaseName") ?? "",
    description: text(node, "DatabaseDescription") ?? "",
    defaultUsername: text(node, "DefaultUserName") ?? "",
    maintenanceHistoryDays: unsigned(
      text(node, "MaintenanceHistoryDays") ?? "365",
    ),
    masterKeyChangeRec: signed(text(node, "MasterKeyChangeRec") ?? "-1"),
    masterKeyChangeForce: signed(text(node, "MasterKeyChangeForce") ?? "-1"),
    masterKeyChangeForceOnce:
      booleanText(node.child("MasterKeyChangeForceOnce")?.text) ?? false,
    protectTitle: booleanChild(memory, "ProtectTitle") ?? false,
    protectUsername: booleanChild(memory, "ProtectUserName") ?? false,
    protectPassword: booleanChild(memory, "ProtectPassword") ?? false,
    protectUrl: booleanChild(memory, "ProtectURL") ?? false,
    protectNotes: booleanChild(memory, "ProtectNotes") ?? false,
    memoryProtection: memory !== undefined,
    recycleBinEnabled: booleanText(text(node, "RecycleBinEnabled")) ?? true,
    historyMaxItems: optionalHistoryLimit(
      text(node, "HistoryMaxItems"),
      0x7fffffff,
    ),
    historyMaxSize: optionalHistoryLimit(
      text(node, "HistoryMaxSize"),
      Number.MAX_SAFE_INTEGER,
    ),
    times: times === undefined ? {} : parseTimes(times),
    customData: parseCustomData(node.child("CustomData"), true),
    customIcons: [],
    legacyBinaries: [],
    binaries: [],
  };
  const optionalTimes: Array<[string, keyof SemanticMeta]> = [
    ["SettingsChanged", "settingsChanged"],
    ["DatabaseNameChanged", "databaseNameChanged"],
    ["DatabaseDescriptionChanged", "databaseDescriptionChanged"],
    ["DefaultUserNameChanged", "defaultUsernameChanged"],
    ["MasterKeyChanged", "masterKeyChanged"],
    ["RecycleBinChanged", "recycleBinChanged"],
    ["EntryTemplatesGroupChanged", "templatesChanged"],
  ];
  for (const [element, property] of optionalTimes) {
    const value = text(node, element);
    if (value !== undefined) {
      (meta as unknown as Record<string, number>)[property] = timestamp(value);
    }
  }
  const color = text(node, "Color");
  if (color !== undefined) {
    meta.color = color;
  }
  const recycle = text(node, "RecycleBinUUID");
  if (recycle !== undefined) {
    meta.recycleBinUuid = uuid(recycle);
  }
  const templates = text(node, "EntryTemplatesGroup");
  if (templates !== undefined) {
    meta.templatesUuid = uuid(templates);
  }
  const selected = text(node, "LastSelectedGroup");
  if (selected !== undefined) {
    meta.selectedGroupUuid = uuid(selected);
  }
  const top = text(node, "LastTopVisibleGroup");
  if (top !== undefined) {
    meta.topVisibleGroupUuid = uuid(top);
  }
  // Protected XML payloads share one stream. Consume binary and icon elements
  // in their source order instead of grouping them by element name.
  for (const child of node.children) {
    checkpoint(context.signal);
    if (child.name === "CustomIcons") {
      for (const icon of child.childrenNamed("Icon")) {
        meta.customIcons.push(parseIcon(icon, context));
      }
    } else if (child.name === "Binaries") {
      await parseLegacyBinaries(child, context, meta);
    }
  }
  return meta;
}

function parseIcon(
  node: XmlNode,
  context: LegacyBinaryContext,
): SemanticCustomIcon {
  const data = node.child("Data");
  if (data === undefined) {
    throw malformed("custom icon is missing Data");
  }
  return {
    id: uuid(requiredText(node, "UUID")),
    data: decodeBinary(data, context),
    name: text(node, "Name"),
    lastModification: optionalTimestamp(text(node, "LastModificationTime")),
  };
}

async function parseLegacyBinaries(
  node: XmlNode,
  context: LegacyBinaryContext,
  meta: SemanticMeta,
): Promise<void> {
  const records: Array<{ id: number; data: Uint8Array; protected: boolean }> =
    [];
  const ids = new Set<number>();
  let recordsBytes = 0;
  for (const binary of node.childrenNamed("Binary")) {
    checkpoint(context.signal);
    if (
      context.binaries.length + records.length >=
        context.limits.maxBinaryRecords
    ) {
      throw resourceLimit("legacy binary count exceeds the configured limit");
    }
    const idText = binary.attribute("ID");
    if (idText === undefined) {
      throw malformed("legacy binary is missing ID");
    }
    const id = unsigned(idText);
    if (ids.has(id)) {
      throw malformed("duplicate legacy binary ID");
    }
    ids.add(id);
    const protectedValue = attributeBoolean(binary, "Protected");
    const data = decodeBinary(binary, context);
    // Enforce the cumulative budget BEFORE/DURING decompression: pass only the
    // remaining aggregate allowance, never the full per-record limit, so many
    // small compressed bombs cannot expand past maxBinaryBytes in aggregate.
    const remaining = context.limits.maxBinaryBytes -
      currentTotalBinaryBytes(context) - recordsBytes;
    if (remaining < 0) {
      data.fill(0);
      throw resourceLimit("KDBX binary bytes exceed the configured limit", { limit: "maxBinaryBytes", maximum: context.limits.maxBinaryBytes });
    }
    let expanded: Uint8Array;
    if (attributeBoolean(binary, "Compressed")) {
      try {
        expanded = await decompressGzipBounded(data, remaining, context.signal);
      } finally {
        data.fill(0);
      }
    } else {
      if (data.length > remaining) {
        data.fill(0);
        throw resourceLimit("KDBX binary bytes exceed the configured limit", { limit: "maxBinaryBytes", maximum: context.limits.maxBinaryBytes });
      }
      expanded = data;
    }
    recordsBytes += expanded.length;
    records.push({ id, data: expanded, protected: protectedValue });
    meta.legacyBinaries.push(expanded);
  }
  records.sort((left, right) => left.id - right.id);
  for (const record of records) {
    const index = addBinary(context, record.data, record.protected);
    context.legacyReferences.set(record.id, index);
    meta.binaries.push({
      id: record.id,
      data: record.data,
      protected: record.protected,
    });
  }
}

export function parseTimes(node: XmlNode): SemanticTimes {
  const result: SemanticTimes = {};
  const mappings: Array<[string, keyof SemanticTimes]> = [
    ["CreationTime", "created"],
    ["LastModificationTime", "modified"],
    ["LastAccessTime", "accessed"],
    ["ExpiryTime", "expires"],
    ["LocationChanged", "locationChanged"],
  ];
  for (const [element, property] of mappings) {
    const value = text(node, element);
    if (value !== undefined) {
      (result as Record<string, number>)[property] = timestamp(value);
    }
  }
  const expires = text(node, "Expires");
  if (expires !== undefined) {
    result.expiresEnabled = booleanText(expires);
  }
  const usage = text(node, "UsageCount");
  if (usage !== undefined) {
    result.usageCount = unsigned(usage);
  }
  return result;
}

export function parseCustomData(
  node: XmlNode | undefined,
  allowTimestamps: boolean,
): SemanticCustomData {
  const result: SemanticCustomData = { items: [] };
  if (node === undefined) {
    return result;
  }
  for (const item of node.childrenNamed("Item")) {
    const key = requiredText(item, "Key");
    if (result.items.some((existing) => existing.key === key)) {
      throw malformed("duplicate KDBX custom-data key");
    }
    const last = optionalTimestamp(text(item, "LastModificationTime"));
    if (last !== undefined && !allowTimestamps) {
      throw unsupported(
        "timestamps on group or entry custom data are unsupported",
      );
    }
    result.items.push({
      key,
      value: requiredText(item, "Value"),
      lastModification: last,
    });
  }
  return result;
}

export function decodeBinary(
  node: XmlNode,
  context: LegacyBinaryContext,
): Uint8Array {
  checkpoint(context.signal);
  let data: Uint8Array;
  try {
    data = base64ToBytes(node.text);
  } catch {
    throw malformed("invalid XML Base64");
  }
  checkBinarySize(data.length, context.limits);
  if (attributeBoolean(node, "Protected")) {
    context.stream.transform(data);
    context.streamOffset += data.length;
  }
  checkpoint(context.signal);
  return data;
}

function currentTotalBinaryBytes(context: LegacyBinaryContext): number {
  if (context.totalBinaryBytes === undefined) {
    let total = 0;
    for (const binary of context.binaries) total += binary.data.length;
    context.totalBinaryBytes = total;
  }
  return context.totalBinaryBytes;
}

export function addBinary(
  context: LegacyBinaryContext,
  data: Uint8Array,
  protectedValue: boolean,
): number {
  if (context.binaries.length >= context.limits.maxBinaryRecords) {
    throw resourceLimit("binary count exceeds the configured limit");
  }
  const total = currentTotalBinaryBytes(context);
  if (total > context.limits.maxBinaryBytes - data.length) {
    throw resourceLimit("binary bytes exceed the configured limit", { limit: "maxBinaryBytes", maximum: context.limits.maxBinaryBytes });
  }
  context.binaries.push({ data, protected: protectedValue });
  context.totalBinaryBytes = total + data.length;
  return context.binaries.length - 1;
}

function checkBinarySize(size: number, limits: KeePassLimits): void {
  if (size > limits.maxBinaryBytes) {
    throw resourceLimit("KDBX binary exceeds the configured limit");
  }
}

function text(node: XmlNode, name: string): string | undefined {
  return node.child(name)?.text;
}

function requiredText(node: XmlNode, name: string): string {
  const value = text(node, name);
  if (value === undefined) {
    throw malformed(`missing XML element ${name}`);
  }
  return value;
}

function uuid(value: string): KeePassUuid {
  return KeePassUuid.fromBase64(value);
}

function timestamp(value: string): number {
  return toKeePassTimestamp(value);
}

function optionalTimestamp(value: string | undefined): number | undefined {
  return value === undefined ? undefined : timestamp(value);
}

function unsigned(value: string): number {
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw malformed(`invalid unsigned XML value ${value}`);
  }
  return Number(value);
}

function optionalHistoryLimit(
  value: string | undefined,
  maximum: number,
): number | undefined {
  if (value === undefined) return undefined;
  if (!/^-?\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw malformed("invalid KeePass history limit");
  }
  const parsed = Number(value);
  if (parsed < -1 || parsed > maximum) {
    throw malformed("KeePass history limit is outside the supported range");
  }
  return parsed;
}

function signed(value: string): number {
  if (!/^-?\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw malformed(`invalid signed XML value ${value}`);
  }
  return Number(value);
}

function booleanText(value: string | undefined): boolean | undefined {
  if (value === undefined || value === "null") {
    return undefined;
  }
  if (value === "True" || value === "true" || value === "1") {
    return true;
  }
  if (value === "False" || value === "false" || value === "0") {
    return false;
  }
  throw malformed("invalid KDBX XML boolean");
}

function booleanChild(
  node: XmlNode | undefined,
  name: string,
): boolean | undefined {
  return node === undefined ? undefined : booleanText(text(node, name));
}

function attributeBoolean(node: XmlNode, name: string): boolean {
  const value = node.attribute(name);
  if (value === undefined) {
    return false;
  }
  if (value === "True" || value === "true" || value === "1") {
    return true;
  }
  if (value === "False" || value === "false" || value === "0") {
    return false;
  }
  throw malformed("invalid KDBX XML boolean");
}

function checkpoint(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw cancelled();
  }
}
