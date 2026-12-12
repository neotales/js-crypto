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
  public constructor(
    public key: string,
    public value: ProtectedValue,
    public protectedValue: boolean = false,
    public protectInMemory: boolean = false,
  ) {}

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

  public [inspect](): string {
    return `Field { key: ${this.key}, length: ${this.value.length}, protected: ${this.protectedValue} }`;
  }
}

export class BinaryRecord {
  public constructor(
    public readonly value: ProtectedValue,
    public readonly protectedValue: boolean,
  ) {}

  public revealBytes(): Uint8Array {
    return this.value.revealBytes();
  }

  public clone(): BinaryRecord {
    return new BinaryRecord(this.value.clone(), this.protectedValue);
  }

  public dispose(): void {
    this.value.dispose();
  }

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
    const index = this.recordsValue.findIndex((record) =>
      record.protectedValue === protectedValue &&
      equal(record.revealBytes(), data)
    );
    return index < 0 ? undefined : index;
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
  public title: string;
  public username = "";
  public url = "";
  public overrideUrl = "";
  public notes = "";
  public password: ProtectedValue;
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
    this.title = title;
    this.id = id;
    this.password = ProtectedValue.fromText("");
  }

  public field(key: string): Field | undefined {
    return this.fields.find((field) => field.key === key);
  }

  public setField(field: Field): void {
    const index = this.fields.findIndex((existing) =>
      existing.key === field.key
    );
    if (index < 0) {
      this.fields.push(field);
    } else {
      this.fields[index].dispose();
      this.fields[index] = field;
    }
  }

  public removeField(key: string): boolean {
    const index = this.fields.findIndex((field) => field.key === key);
    if (index < 0) {
      return false;
    }
    this.fields[index].dispose();
    this.fields.splice(index, 1);
    return true;
  }

  public clearHistory(): void {
    for (const history of this.history) {
      history.dispose();
    }
    this.history.length = 0;
  }

  public clone(): Entry {
    const result = new Entry(this.title, this.id);
    result.username = this.username;
    result.url = this.url;
    result.overrideUrl = this.overrideUrl;
    result.notes = this.notes;
    result.password = this.password.clone();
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
    this.password.dispose();
    for (const field of this.fields) {
      field.dispose();
    }
    for (const history of this.history) {
      history.dispose();
    }
  }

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
    for (const entry of this.entries) {
      entry.dispose();
    }
    for (const group of this.groups) {
      group.dispose();
    }
  }

  public [inspect](): string {
    return `Group { id: ${this.id.toBase64()}, name: ${this.name}, entries: ${this.entries.length}, groups: ${this.groups.length} }`;
  }
}

export class CustomIcon {
  public constructor(
    public id: KeePassUuid,
    public data: Uint8Array,
    public name?: string,
    public lastModification?: number,
  ) {}

  public clone(): CustomIcon {
    return new CustomIcon(
      this.id,
      this.data.slice(),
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
  public constructor(public id: KeePassUuid, public deletedAt: number) {}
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
