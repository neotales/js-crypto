import { KeePassColor, KeePassUuid } from "./primitives.ts";
import { invalidArgument } from "./errors.ts";
import { ProtectedValue } from "./secrets.ts";

const inspect = Symbol.for("nodejs.util.inspect.custom");

export class CustomData {
  public readonly items: Array<
    { key: string; value: string; lastModification?: number }
  > = [];

  public set(key: string, value: string, lastModification?: number): void {
    const existing = this.items.find((item) => item.key === key);
    if (existing === undefined) {
      this.items.push({ key, value, lastModification });
    } else {
      existing.value = value;
      existing.lastModification = lastModification;
    }
  }

  public get(key: string): string | undefined {
    return this.items.find((item) => item.key === key)?.value;
  }

  public clone(): CustomData {
    const result = new CustomData();
    for (const item of this.items) {
      result.items.push({ ...item });
    }
    return result;
  }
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

export function defaultTimes(): KeePassTimes {
  return {
    created: 0,
    modified: 0,
    accessed: 0,
    expires: 0,
    expiresEnabled: false,
    usageCount: 0,
    locationChanged: 0,
  };
}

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

export class Field {
  public key: string;
  public value: ProtectedValue;
  public protectedValue: boolean;
  public protectInMemory: boolean;
  public constructor(
    key: string,
    value: ProtectedValue,
    protectedValue: boolean = false,
    protectInMemory: boolean = false,
  ) {
    this.key = key;
    this.value = value;
    this.protectedValue = protectedValue;
    this.protectInMemory = protectInMemory;
  }

  public clone(): Field {
    return new Field(
      this.key,
      this.value.clone(),
      this.protectedValue,
      this.protectInMemory,
    );
  }

  public dispose(): void {
    this.value.dispose();
  }

  public [Symbol.dispose](): void { this.dispose(); }
  public toJSON(): string { return "[REDACTED]"; }
  public toString(): string { return "[REDACTED]"; }

  public [inspect](): string {
    return `Field { key: ${this.key}, length: ${this.value.length}, protected: ${this.protectedValue} }`;
  }
}

export class BinaryRecord {
  public readonly value: ProtectedValue;
  public readonly protectedValue: boolean;
  public constructor(
    value: ProtectedValue,
    protectedValue: boolean,
  ) {
    this.value = value;
    this.protectedValue = protectedValue;
  }

  public revealBytes(): Uint8Array {
    return this.value.revealBytes();
  }

  public clone(): BinaryRecord {
    return new BinaryRecord(this.value.clone(), this.protectedValue);
  }

  public dispose(): void {
    this.value.dispose();
  }

  public [Symbol.dispose](): void { this.dispose(); }
  public toJSON(): string { return "[REDACTED]"; }
  public toString(): string { return "[REDACTED]"; }

  public [inspect](): string {
    return `BinaryRecord { length: ${this.value.length}, protected: ${this.protectedValue} }`;
  }
}

export class BinaryPool {
  private readonly recordsValue: BinaryRecord[] = [];
  private disposed = false;

  public get records(): readonly BinaryRecord[] {
    return this.recordsValue;
  }

  public get length(): number {
    return this.recordsValue.length;
  }

  public get isDisposed(): boolean {
    return this.disposed;
  }

  public add(
    data: Uint8Array | ProtectedValue,
    protectedValue: boolean,
  ): number {
    if (this.disposed) {
      throw invalidArgument("binary pool is disposed");
    }
    const value = data instanceof ProtectedValue
      ? data
      : ProtectedValue.fromBytes(data);
    this.recordsValue.push(new BinaryRecord(value, protectedValue));
    return this.recordsValue.length - 1;
  }

  public get(reference: number): BinaryRecord | undefined {
    return this.recordsValue[reference];
  }

  public find(data: Uint8Array, protectedValue: boolean): number | undefined {
    for (let index = 0; index < this.recordsValue.length; index++) {
      const record = this.recordsValue[index];
      if (record.protectedValue !== protectedValue) continue;
      // Compare inside withRevealedBytes so the revealed copy is wiped immediately.
      const matches = record.value.withRevealedBytes((bytes) => equal(bytes, data));
      if (matches) return index;
    }
    return undefined;
  }

  public clone(): BinaryPool {
    const result = new BinaryPool();
    for (const record of this.recordsValue) {
      result.recordsValue.push(record.clone());
    }
    return result;
  }

  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    for (const record of this.recordsValue) {
      record.dispose();
    }
    this.recordsValue.length = 0;
  }

  public [Symbol.dispose](): void { this.dispose(); }
  public toJSON(): string { return "[REDACTED]"; }
  public toString(): string { return "[REDACTED]"; }

  public [inspect](): string {
    return `BinaryPool { records: ${this.recordsValue.length}, disposed: ${this.disposed} }`;
  }
}

export interface Attachment {
  name: string;
  reference: number;
}

export class Entry {
  public id: KeePassUuid;
  private titleValue: string;
  private usernameValue = "";
  private urlValue = "";
  public overrideUrl = "";
  private notesValue = "";
  private passwordValue: ProtectedValue;
  public iconId = 48;
  public customIconId: KeePassUuid = KeePassUuid.ZERO;
  public foregroundColor: KeePassColor = new KeePassColor();
  public backgroundColor: KeePassColor = new KeePassColor();
  public qualityCheck: boolean | undefined;
  public previousParentGroupId: KeePassUuid = KeePassUuid.ZERO;
  public tags: string[] = [];
  public times: KeePassTimes = defaultTimes();
  public readonly fields: Field[] = [];
  public readonly attachments: Attachment[] = [];
  public autoType: AutoType = { defaultSequence: "", associations: [] };
  public customData: CustomData = new CustomData();
  public readonly history: Entry[] = [];

  public constructor(title: string, id: KeePassUuid = freshUuid()) {
    this.titleValue = title;
    this.id = id;
    this.passwordValue = ProtectedValue.fromText("");
  }

  public get title(): string {
    return this.titleValue;
  }
  public set title(value: string) {
    this.setTextProjection("Title", value);
  }
  public get username(): string {
    return this.usernameValue;
  }
  public set username(value: string) {
    this.setTextProjection("UserName", value);
  }
  public get url(): string {
    return this.urlValue;
  }
  public set url(value: string) {
    this.setTextProjection("URL", value);
  }
  public get notes(): string {
    return this.notesValue;
  }
  public set notes(value: string) {
    this.setTextProjection("Notes", value);
  }
  public get password(): ProtectedValue {
    return this.passwordValue;
  }
  public set password(value: ProtectedValue) {
    this.setPassword(value);
  }

  /** Updates the canonical Title field and immediately refreshes path lookup. */
  public setTitle(value: string): void {
    this.title = value;
  }
  /** Updates the canonical UserName field and its projection. */
  public setUsername(value: string): void {
    this.username = value;
  }
  /** Updates the canonical URL field and its projection. */
  public setUrl(value: string): void {
    this.url = value;
  }
  /** Updates the canonical Notes field and its projection. */
  public setNotes(value: string): void {
    this.notes = value;
  }

  /**
   * Updates the canonical Password field and live projection with independent
   * copies. Existing field protection flags are retained and the input remains
   * caller-owned.
   */
  public setPassword(value: ProtectedValue): void {
    const field = this.fields.find((item) => item.key === "Password");
    const projection = value.clone();
    if (field !== undefined) {
      const replacement = value.clone();
      const index = this.fields.indexOf(field);
      this.fields[index] = new Field(
        "Password",
        replacement,
        field.protectedValue,
        field.protectInMemory,
      );
      field.dispose();
    }
    this.passwordValue.dispose();
    this.passwordValue = projection;
  }

  private setTextProjection(key: string, value: string): void {
    const field = this.fields.find((item) => item.key === key);
    if (field !== undefined && field.value.revealText() !== value) {
      this.setField(
        new Field(
          key,
          ProtectedValue.fromText(value),
          field.protectedValue,
          field.protectInMemory,
        ),
      );
    }
    if (key === "Title") this.titleValue = value;
    else if (key === "UserName") this.usernameValue = value;
    else if (key === "URL") this.urlValue = value;
    else this.notesValue = value;
  }

  public field(key: string): Field | undefined {
    return this.fields.find((field) => field.key === key);
  }

  /**
   * Takes ownership of `field`, replacing any field with the same key. Known
   * string fields immediately update their live projection; password projection
   * receives an independent value copy. Replacing an existing field disposes
   * the previous field value.
   */
  public setField(field: Field): void {
    const index = this.fields.findIndex((existing) =>
      existing.key === field.key
    );
    const previous = index < 0 ? undefined : this.fields[index];
    if (previous === field) return;
    const replacement =
      this.fields.some((existing) =>
          existing !== previous && existing.value === field.value
        ) || previous?.value === field.value
        ? field.clone()
        : field;
    let projection: ProtectedValue | undefined;
    if (field.key === "Password") projection = replacement.value.clone();
    const projectedText = field.key === "Title" || field.key === "UserName" ||
        field.key === "URL" || field.key === "Notes"
      ? replacement.value.revealText()
      : undefined;
    if (index < 0) {
      this.fields.push(replacement);
    } else {
      this.fields[index] = replacement;
      previous!.dispose();
    }
    if (projectedText !== undefined) {
      if (field.key === "Title") this.titleValue = projectedText;
      else if (field.key === "UserName") this.usernameValue = projectedText;
      else if (field.key === "URL") this.urlValue = projectedText;
      else this.notesValue = projectedText;
    } else if (projection !== undefined) {
      this.passwordValue.dispose();
      this.passwordValue = projection;
    }
  }

  /**
   * Removes and disposes a field. Removing a standard field also clears its
   * projection so a later serializer fallback cannot restore the removed value.
   */
  public removeField(key: string): boolean {
    const index = this.fields.findIndex((field) => field.key === key);
    if (index < 0) {
      return false;
    }
    this.fields[index].dispose();
    this.fields.splice(index, 1);
    if (key === "Title") this.titleValue = "";
    else if (key === "UserName") this.usernameValue = "";
    else if (key === "URL") this.urlValue = "";
    else if (key === "Notes") this.notesValue = "";
    else if (key === "Password") {
      this.passwordValue.dispose();
      this.passwordValue = ProtectedValue.fromText("");
    }
    return true;
  }

  public clearHistory(): void {
    disposeEntries(this.history);
    this.history.length = 0;
  }

  public clone(): Entry {
    validateEntryTree(this);
    const result = new Entry(this.title, this.id);
    result.username = this.username;
    result.url = this.url;
    result.overrideUrl = this.overrideUrl;
    result.notes = this.notes;
    result.password = this.password;
    result.iconId = this.iconId;
    result.customIconId = this.customIconId;
    result.foregroundColor = this.foregroundColor;
    result.backgroundColor = this.backgroundColor;
    result.qualityCheck = this.qualityCheck;
    result.previousParentGroupId = this.previousParentGroupId;
    result.tags = [...this.tags];
    result.times = { ...this.times };
    for (const field of this.fields) {
      result.fields.push(field.clone());
    }
    for (const attachment of this.attachments) {
      result.attachments.push({ ...attachment });
    }
    result.autoType = {
      ...this.autoType,
      associations: this.autoType.associations.map((association) => ({
        ...association,
      })),
    };
    result.customData = this.customData.clone();
    for (const history of this.history) {
      result.history.push(history.clone());
    }
    return result;
  }

  public dispose(): void {
    disposeEntries([this]);
  }

  public [Symbol.dispose](): void { this.dispose(); }
  public toJSON(): string { return "[REDACTED]"; }
  public toString(): string { return "[REDACTED]"; }

  public [inspect](): string {
    return `Entry { id: ${this.id.toBase64()}, titleLength: ${this.title.length}, fields: ${this.fields.length}, history: ${this.history.length} }`;
  }
}

export class Group {
  public id: KeePassUuid;
  public name: string;
  public notes = "";
  public iconId = 48;
  public customIconId: KeePassUuid = KeePassUuid.ZERO;
  public isExpanded = true;
  public enableAutoType: boolean | undefined;
  public enableSearching: boolean | undefined;
  public defaultAutoTypeSequence = "";
  public lastTopVisibleEntryId: KeePassUuid = KeePassUuid.ZERO;
  public previousParentGroupId: KeePassUuid = KeePassUuid.ZERO;
  public tags: string[] = [];
  public times: KeePassTimes = defaultTimes();
  public customData: CustomData = new CustomData();
  public readonly groups: Group[] = [];
  public readonly entries: Entry[] = [];

  public constructor(name: string, id: KeePassUuid = freshUuid()) {
    this.name = name;
    this.id = id;
  }

  public clone(): Group {
    validateGroupTree(this);
    const result = new Group(this.name, this.id);
    result.notes = this.notes;
    result.iconId = this.iconId;
    result.customIconId = this.customIconId;
    result.isExpanded = this.isExpanded;
    result.enableAutoType = this.enableAutoType;
    result.enableSearching = this.enableSearching;
    result.defaultAutoTypeSequence = this.defaultAutoTypeSequence;
    result.lastTopVisibleEntryId = this.lastTopVisibleEntryId;
    result.previousParentGroupId = this.previousParentGroupId;
    result.tags = [...this.tags];
    result.times = { ...this.times };
    result.customData = this.customData.clone();
    for (const entry of this.entries) {
      result.entries.push(entry.clone());
    }
    for (const group of this.groups) {
      result.groups.push(group.clone());
    }
    return result;
  }

  public dispose(): void {
    disposeGroups([this]);
  }

  public [Symbol.dispose](): void { this.dispose(); }
  public toJSON(): string { return "[REDACTED]"; }
  public toString(): string { return "[REDACTED]"; }

  public [inspect](): string {
    return `Group { id: ${this.id.toBase64()}, name: ${this.name}, entries: ${this.entries.length}, groups: ${this.groups.length} }`;
  }
}

const MAX_MODEL_DEPTH = 256;

function validateEntryTree(root: Entry): void {
  validateEntryGraph(root, new Set<Entry>());
}

function validateEntryGraph(root: Entry, seen: Set<Entry>): void {
  const stack: Array<{ entry: Entry; depth: number }> = [{
    entry: root,
    depth: 0,
  }];
  while (stack.length > 0) {
    const { entry, depth } = stack.pop()!;
    if (depth > MAX_MODEL_DEPTH || seen.has(entry)) {
      throw invalidArgument("entry history is cyclic, shared, or too deep");
    }
    seen.add(entry);
    for (const history of entry.history) {
      stack.push({ entry: history, depth: depth + 1 });
    }
  }
}

function validateGroupTree(root: Group): void {
  const seenGroups = new Set<Group>();
  const seenEntries = new Set<Entry>();
  const groups: Array<{ group: Group; depth: number }> = [{
    group: root,
    depth: 0,
  }];
  while (groups.length > 0) {
    const { group, depth } = groups.pop()!;
    if (depth > MAX_MODEL_DEPTH || seenGroups.has(group)) {
      throw invalidArgument("group tree is cyclic, shared, or too deep");
    }
    seenGroups.add(group);
    for (const entry of group.entries) {
      validateEntryGraph(entry, seenEntries);
    }
    for (const child of group.groups) {
      groups.push({ group: child, depth: depth + 1 });
    }
  }
}

function disposeEntries(roots: readonly Entry[]): void {
  const seen = new Set<Entry>();
  const stack = [...roots];
  while (stack.length > 0) {
    const entry = stack.pop()!;
    if (seen.has(entry)) continue;
    seen.add(entry);
    entry.password.dispose();
    for (const field of entry.fields) field.dispose();
    for (const history of entry.history) stack.push(history);
  }
}

function disposeGroups(roots: readonly Group[]): void {
  const seen = new Set<Group>();
  const entries: Entry[] = [];
  const stack = [...roots];
  while (stack.length > 0) {
    const group = stack.pop()!;
    if (seen.has(group)) continue;
    seen.add(group);
    for (const entry of group.entries) entries.push(entry);
    for (const child of group.groups) stack.push(child);
  }
  disposeEntries(entries);
}

export class CustomIcon {
  public id: KeePassUuid;
  public data: Uint8Array;
  public name: string | undefined;
  public lastModification: number | undefined;
  public constructor(
    id: KeePassUuid,
    data: Uint8Array,
    name?: string,
    lastModification?: number,
  ) {
    this.id = id;
    this.data = Uint8Array.from(data);
    this.name = name;
    this.lastModification = lastModification;
  }

  public clone(): CustomIcon {
    return new CustomIcon(
      this.id,
      Uint8Array.from(this.data),
      this.name,
      this.lastModification,
    );
  }

  public [inspect](): string {
    return `CustomIcon { id: ${this.id.toBase64()}, bytes: ${this.data.length}, nameLength: ${
      this.name?.length ?? 0
    } }`;
  }
}

export class DeletedObject {
  public id: KeePassUuid;
  public deletedAt: number;
  public constructor(id: KeePassUuid, deletedAt: number) {
    this.id = id;
    this.deletedAt = deletedAt;
  }
}

export class Metadata {
  public generator = "";
  public name = "";
  public description = "";
  public defaultUsername = "";
  public settingsChanged: number | undefined;
  public databaseNameChanged: number | undefined;
  public databaseDescriptionChanged: number | undefined;
  public defaultUsernameChanged: number | undefined;
  public masterKeyChanged: number | undefined;
  public maintenanceHistoryDays = 365;
  public color: KeePassColor = new KeePassColor();
  public masterKeyChangeRec = -1;
  public masterKeyChangeForce = -1;
  public masterKeyChangeForceOnce = false;
  public protectTitle = false;
  public protectUsername = false;
  public protectPassword = false;
  public protectUrl = false;
  public protectNotes = false;
  public memoryProtection = false;
  public recycleBinEnabled = true;
  public recycleBinUuid: KeePassUuid = KeePassUuid.ZERO;
  public recycleBinChanged: number | undefined;
  public templatesUuid: KeePassUuid = KeePassUuid.ZERO;
  public templatesChanged: number | undefined;
  public selectedGroupUuid: KeePassUuid = KeePassUuid.ZERO;
  public topVisibleGroupUuid: KeePassUuid = KeePassUuid.ZERO;
  public historyMaxItems: number | undefined;
  public historyMaxSize: number | undefined;
  public times: KeePassTimes = defaultTimes();
  public customData: CustomData = new CustomData();
  public customIcons: CustomIcon[] = [];
  public legacyBinaries: Uint8Array[] = [];
}

export type KeePassMeta = Metadata;
export type KeePassGroup = Group;
export type KeePassEntry = Entry;
export type KeePassField = Field;
export type KeePassAttachment = Attachment;

export enum MergeStrategy {
  KeepTarget = "keep-target",
  PreferSource = "prefer-source",
  NewestModification = "newest-modification",
}

function freshUuid(): KeePassUuid {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return new KeePassUuid(bytes);
}

function equal(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length &&
    left.every((value, index) => value === right[index]);
}
