import { utf8Decode, utf8Encode } from "../text.ts";
import { cancelled, malformed, resourceLimit } from "../errors.ts";
import { KeePassUuid } from "../primitives.ts";
import type { XmlNode } from "./ast.ts";
import {
  addBinary,
  decodeBinary,
  type LegacyBinaryContext,
  parseCustomData,
  parseTimes,
} from "./meta_codec.ts";
import type {
  SemanticAutoType,
  SemanticBinary,
  SemanticEntry,
  SemanticField,
  SemanticGroup,
} from "../xml.ts";

export async function parseTreeXml(
  node: XmlNode,
  context: LegacyBinaryContext,
): Promise<SemanticGroup> {
  const result = await parseGroup(node, context);
  validateReferences(result, context);
  return result;
}

async function parseGroup(
  node: XmlNode,
  context: LegacyBinaryContext,
): Promise<SemanticGroup> {
  checkpoint(context.signal);
  const result: SemanticGroup = {
    id: uuid(node, "UUID"),
    name: text(node, "Name") ?? "Group",
    notes: text(node, "Notes") ?? "",
    iconId: unsigned(text(node, "IconID") ?? "48"),
    isExpanded: booleanText(text(node, "IsExpanded")) ?? true,
    enableAutoType: nullableBoolean(text(node, "EnableAutoType")),
    enableSearching: nullableBoolean(text(node, "EnableSearching")),
    defaultAutoTypeSequence: text(node, "DefaultAutoTypeSequence") ?? "",
    tags: tags(text(node, "Tags")),
    times: node.child("Times") === undefined
      ? {}
      : parseTimes(node.child("Times")!),
    customData: parseCustomData(node.child("CustomData"), false),
    entries: [],
    groups: [],
  };
  const customIcon = text(node, "CustomIconUUID");
  if (customIcon !== undefined) {
    result.customIconId = uuidValue(customIcon);
  }
  const top = text(node, "LastTopVisibleEntry");
  if (top !== undefined) {
    result.lastTopVisibleEntryId = uuidValue(top);
  }
  const previous = text(node, "PreviousParentGroup");
  if (previous !== undefined) {
    result.previousParentGroupId = uuidValue(previous);
  }
  for (const child of node.children) {
    checkpoint(context.signal);
    if (child.name === "Entry") {
      result.entries.push(await parseEntry(child, context));
    } else if (child.name === "Group") {
      result.groups.push(await parseGroup(child, context));
    }
  }
  return result;
}

async function parseEntry(
  node: XmlNode,
  context: LegacyBinaryContext,
): Promise<SemanticEntry> {
  checkpoint(context.signal);
  // Enforce maxEntries incrementally DURING parsing (history entries recurse
  // through here too), so an over-limit document aborts immediately instead
  // of after the whole tree has been built.
  context.entryCount = (context.entryCount ?? 0) + 1;
  if (context.entryCount > context.limits.maxEntries) {
    throw resourceLimit("KDBX entry count exceeds the configured limit", { limit: "maxEntries", requested: context.entryCount, maximum: context.limits.maxEntries });
  }
  const result: SemanticEntry = {
    id: uuid(node, "UUID"),
    name: text(node, "Name") ?? "Entry",
    username: "",
    url: "",
    overrideUrl: text(node, "OverrideURL") ?? "",
    notes: "",
    iconId: unsigned(text(node, "IconID") ?? "48"),
    tags: tags(text(node, "Tags")),
    times: node.child("Times") === undefined
      ? {}
      : parseTimes(node.child("Times")!),
    fields: [],
    attachments: [],
    autoType: { defaultSequence: "", associations: [] },
    customData: parseCustomData(node.child("CustomData"), false),
    history: [],
  };
  const customIcon = text(node, "CustomIconUUID");
  if (customIcon !== undefined) {
    result.customIconId = uuidValue(customIcon);
  }
  const previous = text(node, "PreviousParentGroup");
  if (previous !== undefined) {
    result.previousParentGroupId = uuidValue(previous);
  }
  for (const child of node.children) {
    checkpoint(context.signal);
    if (child.name === "String") {
      result.fields.push(parseField(child, context));
    } else if (child.name === "Binary") {
      result.attachments.push(parseAttachment(child, context));
    } else if (child.name === "AutoType") {
      result.autoType = parseAutoType(child);
    } else if (child.name === "History") {
      for (const historyEntry of child.childrenNamed("Entry")) {
        result.history.push(await parseEntry(historyEntry, context));
      }
    }
  }
  for (const field of result.fields) {
    if (field.key === "Title") {
      result.name = field.value;
    } else if (field.key === "UserName") {
      result.username = field.value;
    } else if (field.key === "URL") {
      result.url = field.value;
    } else if (field.key === "Notes") {
      result.notes = field.value;
    }
  }
  const quality = text(node, "QualityCheck");
  if (quality !== undefined) {
    result.qualityCheck = booleanText(quality);
  }
  const foreground = text(node, "ForegroundColor");
  if (foreground !== undefined) {
    result.foregroundColor = foreground;
  }
  const background = text(node, "BackgroundColor");
  if (background !== undefined) {
    result.backgroundColor = background;
  }
  return result;
}

function parseField(
  node: XmlNode,
  context: LegacyBinaryContext,
): SemanticField {
  const key = requiredText(node, "Key");
  const value = node.child("Value");
  if (value === undefined) {
    throw malformed("String is missing Value");
  }
  const protectedValue = attributeBoolean(value, "Protected");
  const protectInMemory = attributeBoolean(value, "ProtectInMemory");
  if (protectedValue) {
    const bytes = decodeBinary(value, context);
    let decoded: string;
    try {
      decoded = utf8Decode(bytes, true);
    } catch {
      throw malformed("protected field is not UTF-8");
    }
    return { key, value: decoded, bytes, protected: true, protectInMemory };
  }
  return {
    key,
    value: value.text,
    bytes: utf8Encode(value.text),
    protected: false,
    protectInMemory,
  };
}

function parseAttachment(
  node: XmlNode,
  context: LegacyBinaryContext,
): SemanticBinary {
  const key = requiredText(node, "Key");
  const value = node.child("Value");
  if (value === undefined) {
    throw malformed("Binary is missing Value");
  }
  const referenceText = value.attribute("Ref");
  if (referenceText !== undefined) {
    const id = unsigned(referenceText);
    const reference = context.legacyBinaryReferences
      ? context.legacyReferences.get(id)
      : id;
    return { key, reference, protected: false };
  }
  const protectedValue = attributeBoolean(value, "Protected");
  const data = decodeBinary(value, context);
  const reference = addBinary(context, data, protectedValue);
  return { key, reference, data, protected: protectedValue };
}

function parseAutoType(node: XmlNode): SemanticAutoType {
  const result: SemanticAutoType = {
    defaultSequence: text(node, "DefaultSequence") ?? "",
    associations: [],
  };
  const enabled = text(node, "Enabled");
  if (enabled !== undefined) {
    result.enabled = booleanText(enabled);
  }
  const obfuscated = text(node, "Obfuscated");
  if (obfuscated !== undefined) {
    result.obfuscated = booleanText(obfuscated);
  }
  const transfer = text(node, "DataTransferObfuscation");
  if (transfer !== undefined) {
    result.obfuscated = transfer !== "0";
  }
  for (const association of node.childrenNamed("Association")) {
    result.associations.push({
      window: text(association, "Window") ?? "",
      keystrokes: text(association, "KeystrokeSequence") ??
        text(association, "Keystrokes") ?? "",
    });
  }
  return result;
}

function validateReferences(
  group: SemanticGroup,
  context: LegacyBinaryContext,
): void {
  for (const entry of group.entries) {
    validateEntry(entry, context);
  }
  for (const child of group.groups) {
    validateReferences(child, context);
  }
}

function validateEntry(
  entry: SemanticEntry,
  context: LegacyBinaryContext,
): void {
  for (const attachment of entry.attachments) {
    if (
      attachment.reference === undefined ||
      attachment.reference >= context.binaries.length
    ) {
      throw malformed("attachment references a missing binary");
    }
  }
  for (const history of entry.history) {
    validateEntry(history, context);
  }
}

function uuid(node: XmlNode, name: string): KeePassUuid {
  const value = text(node, name);
  if (value === undefined) {
    throw malformed(`entry or group is missing ${name}`);
  }
  return uuidValue(value);
}

function uuidValue(value: string): KeePassUuid {
  return KeePassUuid.fromBase64(value);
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

function tags(value: string | undefined): string[] {
  return value === undefined || value.length === 0
    ? []
    : value.split(";").filter((tag) => tag.length > 0);
}

function unsigned(value: string): number {
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw malformed(`invalid unsigned XML value ${value}`);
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

function nullableBoolean(value: string | undefined): boolean | undefined {
  if (value === undefined || value === "null") {
    return undefined;
  }
  return booleanText(value);
}

function attributeBoolean(node: XmlNode, name: string): boolean {
  const value = node.attribute(name);
  if (value === undefined) {
    return false;
  }
  // Not `booleanText`, which maps the text "null" to undefined. An attribute is either absent
  // or a real boolean, so the cases are spelled out here, as they are in meta_codec.ts.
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
