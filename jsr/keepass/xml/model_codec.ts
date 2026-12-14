import { utf8Encode } from "../text.ts";
import { malformed, unsupported } from "../errors.ts";
import { KeePassColor, KeePassUuid } from "../primitives.ts";
import { Database } from "../database.ts";
import {
  BinaryPool,
  CustomData,
  CustomIcon,
  Entry,
  Field,
  Group,
  type KeePassTimes,
  Metadata,
} from "../metadata.ts";
import { ProtectedValue } from "../secrets.ts";
import type {
  SemanticAutoType,
  SemanticBinary,
  SemanticCustomData,
  SemanticDatabase,
  SemanticEntry,
  SemanticField,
  SemanticGroup,
  SemanticTimes,
} from "../xml.ts";

/**
 * Converts parsed XML semantics to the mutable database model. XML metadata
 * remains in `database.meta`; outer-header custom data stays empty because
 * plaintext XML cannot carry that data.
 */
export function semanticToDatabase(document: SemanticDatabase): Database {
  const result = new Database();
  try {
    result.meta = metadataFromSemantic(document.meta);
    result.root = groupFromSemantic(document.root);
    result.deletedObjects.push(
      ...document.deletedObjects.map((item) => ({
        id: item.id,
        deletedAt: item.deletedAt,
      })),
    );
    for (const binary of document.binaries) {
      result.binaryPool.add(binary.data, binary.protected);
    }
    validateModel(result);
    result.canSaveLosslessly = document.canSaveLosslessly;
    return result;
  } catch (error) {
    result.dispose();
    throw error;
  }
}

/**
 * Converts a database to plain XML semantics. Throws when outer-header custom
 * data is present rather than silently dropping data XML cannot represent.
 */
export function databaseToSemantic(database: Database): SemanticDatabase {
  if (
    database.publicCustomData.items.length > 0 ||
    database.typedPublicCustomData.items.length > 0
  ) {
    throw unsupported(
      "plain XML cannot represent public outer-header custom data",
    );
  }
  const result: SemanticDatabase = {
    meta: metadataToSemantic(database.meta),
    root: groupToSemantic(database.root, database.binaryPool),
    deletedObjects: database.deletedObjects.map((item) => ({
      id: item.id,
      deletedAt: item.deletedAt,
    })),
    binaries: database.binaryPool.records.map((record) => ({
      data: record.revealBytes(),
      protected: record.protectedValue,
    })),
    canSaveLosslessly: database.canSaveLosslessly,
    preservedUnknown: [],
  };
  result.meta.legacyBinaries = database.meta.legacyBinaries.map((binary) =>
    Uint8Array.from(binary)
  );
  return result;
}

/**
 * Wipe temporary revealed field/binary/icon byte buffers held by a semantic
 * document. Call only after the document's bytes have been copied into their
 * final owner (Database model or serialized XML); buffers shared with a
 * retained semantic document must not be wiped.
 */
export function wipeSemanticDatabase(document: SemanticDatabase): void {
  const wipeEntry = (entry: SemanticEntry): void => {
    for (const field of entry.fields) field.bytes?.fill(0);
    for (const attachment of entry.attachments) attachment.data?.fill(0);
    for (const history of entry.history) wipeEntry(history);
  };
  const wipeGroup = (group: SemanticGroup): void => {
    for (const entry of group.entries) wipeEntry(entry);
    for (const child of group.groups) wipeGroup(child);
  };
  wipeGroup(document.root);
  for (const binary of document.binaries) binary.data.fill(0);
  for (const binary of document.meta.legacyBinaries) binary.fill(0);
  for (const icon of document.meta.customIcons) icon.data.fill(0);
}

function metadataFromSemantic(source: SemanticDatabase["meta"]): Metadata {
  const result = new Metadata();
  result.generator = source.generator;
  result.name = source.name;
  result.description = source.description;
  result.defaultUsername = source.defaultUsername;
  result.settingsChanged = source.settingsChanged;
  result.databaseNameChanged = source.databaseNameChanged;
  result.databaseDescriptionChanged = source.databaseDescriptionChanged;
  result.defaultUsernameChanged = source.defaultUsernameChanged;
  result.masterKeyChanged = source.masterKeyChanged;
  result.maintenanceHistoryDays = source.maintenanceHistoryDays;
  result.color = new KeePassColor(
    source.color === undefined || source.color.length === 0
      ? undefined
      : colorTuple(source.color),
  );
  result.masterKeyChangeRec = source.masterKeyChangeRec;
  result.masterKeyChangeForce = source.masterKeyChangeForce;
  result.masterKeyChangeForceOnce = source.masterKeyChangeForceOnce;
  result.protectTitle = source.protectTitle;
  result.protectUsername = source.protectUsername;
  result.protectPassword = source.protectPassword;
  result.protectUrl = source.protectUrl;
  result.protectNotes = source.protectNotes;
  result.memoryProtection = source.memoryProtection;
  result.recycleBinEnabled = source.recycleBinEnabled;
  if (source.recycleBinUuid !== undefined) {
    result.recycleBinUuid = source.recycleBinUuid;
  }
  result.recycleBinChanged = source.recycleBinChanged;
  if (source.templatesUuid !== undefined) {
    result.templatesUuid = source.templatesUuid;
  }
  result.templatesChanged = source.templatesChanged;
  if (source.selectedGroupUuid !== undefined) {
    result.selectedGroupUuid = source.selectedGroupUuid;
  }
  if (source.topVisibleGroupUuid !== undefined) {
    result.topVisibleGroupUuid = source.topVisibleGroupUuid;
  }
  result.historyMaxItems = source.historyMaxItems;
  result.historyMaxSize = source.historyMaxSize;
  result.times = timesFromSemantic(source.times);
  for (const item of source.customData.items) {
    result.customData.set(item.key, item.value, item.lastModification);
  }
  result.customIcons = source.customIcons.map((icon) =>
    new CustomIcon(
      icon.id,
      Uint8Array.from(icon.data),
      icon.name,
      icon.lastModification,
    )
  );
  result.legacyBinaries = source.legacyBinaries.map((binary) =>
    Uint8Array.from(binary)
  );
  return result;
}

function groupFromSemantic(source: SemanticGroup): Group {
  const result = new Group(source.name, source.id);
  result.notes = source.notes;
  result.iconId = source.iconId;
  if (source.customIconId !== undefined) {
    result.customIconId = source.customIconId;
  }
  result.isExpanded = source.isExpanded;
  result.enableAutoType = source.enableAutoType;
  result.enableSearching = source.enableSearching;
  result.defaultAutoTypeSequence = source.defaultAutoTypeSequence;
  if (source.lastTopVisibleEntryId !== undefined) {
    result.lastTopVisibleEntryId = source.lastTopVisibleEntryId;
  }
  if (source.previousParentGroupId !== undefined) {
    result.previousParentGroupId = source.previousParentGroupId;
  }
  result.tags = [...source.tags];
  result.times = timesFromSemantic(source.times);
  result.customData = customDataFromSemantic(source.customData);
  for (const entry of source.entries) {
    result.entries.push(entryFromSemantic(entry));
  }
  for (const group of source.groups) {
    result.groups.push(groupFromSemantic(group));
  }
  return result;
}

function entryFromSemantic(source: SemanticEntry): Entry {
  const result = new Entry(source.name, source.id);
  result.username = source.username;
  result.url = source.url;
  result.overrideUrl = source.overrideUrl ?? "";
  result.notes = source.notes;
  result.iconId = source.iconId;
  if (source.customIconId !== undefined) {
    result.customIconId = source.customIconId;
  }
  if (source.foregroundColor !== undefined && source.foregroundColor.length > 0) {
    result.foregroundColor = new KeePassColor(
      colorTuple(source.foregroundColor),
    );
  }
  if (source.backgroundColor !== undefined && source.backgroundColor.length > 0) {
    result.backgroundColor = new KeePassColor(
      colorTuple(source.backgroundColor),
    );
  }
  result.qualityCheck = source.qualityCheck;
  if (source.previousParentGroupId !== undefined) {
    result.previousParentGroupId = source.previousParentGroupId;
  }
  result.tags = [...source.tags];
  result.times = timesFromSemantic(source.times);
  result.autoType = autoTypeToModel(source.autoType);
  result.customData = customDataFromSemantic(source.customData);
  for (const field of source.fields) {
    const value = field.protected
      ? ProtectedValue.fromBytes(
        field.bytes ?? utf8Encode(field.value),
      )
      : ProtectedValue.fromText(field.value);
    const converted = new Field(
      field.key,
      value,
      field.protected,
      field.protectInMemory,
    );
    result.fields.push(converted);
    if (field.key === "Password") {
      result.password = value;
    }
  }
  for (const attachment of source.attachments) {
    result.attachments.push({
      name: attachment.key,
      reference: attachment.reference ?? invalidReference(),
    });
  }
  for (const history of source.history) {
    result.history.push(entryFromSemantic(history));
  }
  return result;
}

function metadataToSemantic(source: Metadata): SemanticDatabase["meta"] {
  return {
    generator: source.generator,
    name: source.name,
    description: source.description,
    defaultUsername: source.defaultUsername,
    settingsChanged: source.settingsChanged,
    databaseNameChanged: source.databaseNameChanged,
    databaseDescriptionChanged: source.databaseDescriptionChanged,
    defaultUsernameChanged: source.defaultUsernameChanged,
    masterKeyChanged: source.masterKeyChanged,
    maintenanceHistoryDays: source.maintenanceHistoryDays,
    color: source.color.rgb === undefined ? undefined : source.color.toString(),
    masterKeyChangeRec: source.masterKeyChangeRec,
    masterKeyChangeForce: source.masterKeyChangeForce,
    masterKeyChangeForceOnce: source.masterKeyChangeForceOnce,
    protectTitle: source.protectTitle,
    protectUsername: source.protectUsername,
    protectPassword: source.protectPassword,
    protectUrl: source.protectUrl,
    protectNotes: source.protectNotes,
    memoryProtection: source.memoryProtection,
    recycleBinEnabled: source.recycleBinEnabled,
    recycleBinUuid: nonzero(source.recycleBinUuid),
    recycleBinChanged: source.recycleBinChanged,
    templatesUuid: nonzero(source.templatesUuid),
    templatesChanged: source.templatesChanged,
    selectedGroupUuid: nonzero(source.selectedGroupUuid),
    topVisibleGroupUuid: nonzero(source.topVisibleGroupUuid),
    historyMaxItems: source.historyMaxItems,
    historyMaxSize: source.historyMaxSize,
    times: timesToSemantic(source.times),
    customData: customDataToSemantic(source.customData),
    customIcons: source.customIcons.map((icon) => ({
      id: icon.id,
      data: Uint8Array.from(icon.data),
      name: icon.name,
      lastModification: icon.lastModification,
    })),
    legacyBinaries: source.legacyBinaries.map((binary) =>
      Uint8Array.from(binary)
    ),
    binaries: [],
  };
}

function groupToSemantic(source: Group, pool: BinaryPool): SemanticGroup {
  return {
    id: source.id,
    name: source.name,
    notes: source.notes,
    iconId: source.iconId,
    customIconId: nonzero(source.customIconId),
    isExpanded: source.isExpanded,
    enableAutoType: source.enableAutoType,
    enableSearching: source.enableSearching,
    defaultAutoTypeSequence: source.defaultAutoTypeSequence,
    lastTopVisibleEntryId: nonzero(source.lastTopVisibleEntryId),
    previousParentGroupId: nonzero(source.previousParentGroupId),
    tags: [...source.tags],
    times: timesToSemantic(source.times),
    customData: customDataToSemantic(source.customData),
    entries: source.entries.map((entry) => entryToSemantic(entry, pool)),
    groups: source.groups.map((group) => groupToSemantic(group, pool)),
  };
}

function entryToSemantic(source: Entry, pool: BinaryPool): SemanticEntry {
  const fields: SemanticField[] = source.fields.map((field) => ({
    key: field.key,
    value: field.value.revealText(),
    bytes: field.value.revealBytes(),
    protected: field.protectedValue,
    protectInMemory: field.protectInMemory,
  }));
  if (
    source.password.length > 0 &&
    !fields.some((field) => field.key === "Password")
  ) {
    fields.push({
      key: "Password",
      value: source.password.revealText(),
      bytes: source.password.revealBytes(),
      protected: true,
      protectInMemory: false,
    });
  }
  const attachments: SemanticBinary[] = source.attachments.map((
    attachment,
  ) => ({
    key: attachment.name,
    reference: attachment.reference,
    protected: pool.get(attachment.reference)?.protectedValue ?? false,
  }));
  return {
    id: source.id,
    name: source.title,
    username: source.username,
    url: source.url,
    overrideUrl: source.overrideUrl,
    notes: source.notes,
    iconId: source.iconId,
    customIconId: nonzero(source.customIconId),
    foregroundColor: source.foregroundColor.rgb === undefined
      ? undefined
      : source.foregroundColor.toString(),
    backgroundColor: source.backgroundColor.rgb === undefined
      ? undefined
      : source.backgroundColor.toString(),
    qualityCheck: source.qualityCheck,
    previousParentGroupId: nonzero(source.previousParentGroupId),
    tags: [...source.tags],
    times: timesToSemantic(source.times),
    fields,
    attachments,
    autoType: autoTypeToSemantic(source.autoType),
    customData: customDataToSemantic(source.customData),
    history: source.history.map((history) => entryToSemantic(history, pool)),
  };
}

function validateModel(database: Database): void {
  const groupIds = new Set<string>();
  const entryIds = new Set<string>();
  const entrySet = new Set<string>();
  const collect = (group: Group): void => {
    const groupKey = group.id.toBase64();
    if (groupIds.has(groupKey)) {
      throw malformed("duplicate group UUID");
    }
    groupIds.add(groupKey);
    for (const entry of group.entries) {
      const key = entry.id.toBase64();
      if (entryIds.has(key)) {
        throw malformed("duplicate entry UUID");
      }
      entryIds.add(key);
      entrySet.add(key);
      for (const history of entry.history) {
        validateHistoryReferences(history, entrySet);
      }
    }
    for (const child of group.groups) {
      collect(child);
    }
  };
  collect(database.root);
  for (const deleted of database.deletedObjects) {
    if (
      entryIds.has(deleted.id.toBase64()) || groupIds.has(deleted.id.toBase64())
    ) {
      throw malformed("deleted object UUID duplicates live state");
    }
  }
  const iconIds = new Set(
    database.meta.customIcons.map((icon) => icon.id.toBase64()),
  );
  const checkIcon = (id: KeePassUuid | undefined): void => {
    if (id !== undefined && !isZero(id) && !iconIds.has(id.toBase64())) {
      throw malformed("custom icon reference is missing");
    }
  };
  const checkGroups = (group: Group): void => {
    checkIcon(group.customIconId);
    for (const entry of group.entries) {
      checkIcon(entry.customIconId);
      validateHistoryModel(entry, database, checkIcon);
    }
    for (const child of group.groups) {
      checkGroups(child);
    }
  };
  checkGroups(database.root);
  for (
    const id of [
      database.meta.recycleBinUuid,
      database.meta.templatesUuid,
      database.meta.selectedGroupUuid,
      database.meta.topVisibleGroupUuid,
    ]
  ) {
    if (!isZero(id) && !groupIds.has(id.toBase64())) {
      throw malformed("metadata group reference is missing");
    }
  }
}

function validateHistoryReferences(entry: Entry, active: Set<string>): void {
  for (const history of entry.history) {
    if (active.has(history.id.toBase64())) {
      continue;
    }
    validateHistoryReferences(history, active);
  }
}

function validateHistoryModel(
  entry: Entry,
  database: Database,
  checkIcon: (id: KeePassUuid | undefined) => void,
): void {
  for (const history of entry.history) {
    checkIcon(history.customIconId);
    for (const attachment of history.attachments) {
      if (attachment.reference >= database.binaryPool.length) {
        throw malformed("attachment reference is missing");
      }
    }
    validateHistoryModel(history, database, checkIcon);
  }
}

function timesFromSemantic(source: SemanticTimes): KeePassTimes {
  return {
    created: source.created ?? 0,
    modified: source.modified ?? 0,
    accessed: source.accessed ?? 0,
    expires: source.expires ?? 0,
    expiresEnabled: source.expiresEnabled ?? false,
    usageCount: source.usageCount ?? 0,
    locationChanged: source.locationChanged ?? 0,
  };
}

function timesToSemantic(source: KeePassTimes): SemanticTimes {
  return {
    created: source.created,
    modified: source.modified,
    accessed: source.accessed,
    expires: source.expires,
    expiresEnabled: source.expiresEnabled,
    usageCount: source.usageCount,
    locationChanged: source.locationChanged,
  };
}

function customDataFromSemantic(source: SemanticCustomData): CustomData {
  const result = new CustomData();
  for (const item of source.items) {
    result.set(item.key, item.value, item.lastModification);
  }
  return result;
}

function customDataToSemantic(source: CustomData): SemanticCustomData {
  return { items: source.items.map((item) => ({ ...item })) };
}

function autoTypeToModel(source: SemanticAutoType): Entry["autoType"] {
  return {
    enabled: source.enabled,
    obfuscated: source.obfuscated,
    defaultSequence: source.defaultSequence,
    associations: source.associations.map((association) => ({
      ...association,
    })),
  };
}

function autoTypeToSemantic(source: Entry["autoType"]): SemanticAutoType {
  return {
    enabled: source.enabled,
    obfuscated: source.obfuscated,
    defaultSequence: source.defaultSequence,
    associations: source.associations.map((association) => ({
      ...association,
    })),
  };
}

function colorTuple(value: string): [number, number, number] {
  const parsed = KeePassColor.parse(value);
  if (parsed.rgb === undefined) {
    throw malformed("invalid color");
  }
  return parsed.rgb;
}

function nonzero(id: KeePassUuid): KeePassUuid | undefined {
  return isZero(id) ? undefined : id;
}

function isZero(id: KeePassUuid): boolean {
  return id.bytes.every((value) => value === 0);
}

function invalidReference(): number {
  throw malformed("attachment reference is missing");
}
