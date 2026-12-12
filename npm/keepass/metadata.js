import { KeePassColor, KeePassUuid } from "./primitives.js";
import { invalidArgument } from "./errors.js";
import { ProtectedValue } from "./secrets.js";
const inspect = Symbol.for("nodejs.util.inspect.custom");
export class CustomData {
    items = [];
    set(key, value, lastModification) {
        const existing = this.items.find((item) => item.key === key);
        if (existing === undefined) {
            this.items.push({ key, value, lastModification });
        }
        else {
            existing.value = value;
            existing.lastModification = lastModification;
        }
    }
    get(key) {
        return this.items.find((item) => item.key === key)?.value;
    }
    clone() {
        const result = new CustomData();
        for (const item of this.items) {
            result.items.push({ ...item });
        }
        return result;
    }
}
export function defaultTimes() {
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
export class Field {
    key;
    value;
    protectedValue;
    protectInMemory;
    constructor(key, value, protectedValue = false, protectInMemory = false) {
        this.key = key;
        this.value = value;
        this.protectedValue = protectedValue;
        this.protectInMemory = protectInMemory;
    }
    clone() {
        return new Field(this.key, this.value.clone(), this.protectedValue, this.protectInMemory);
    }
    dispose() {
        this.value.dispose();
    }
    [inspect]() {
        return `Field { key: ${this.key}, length: ${this.value.length}, protected: ${this.protectedValue} }`;
    }
}
export class BinaryRecord {
    value;
    protectedValue;
    constructor(value, protectedValue) {
        this.value = value;
        this.protectedValue = protectedValue;
    }
    revealBytes() {
        return this.value.revealBytes();
    }
    clone() {
        return new BinaryRecord(this.value.clone(), this.protectedValue);
    }
    dispose() {
        this.value.dispose();
    }
    [inspect]() {
        return `BinaryRecord { length: ${this.value.length}, protected: ${this.protectedValue} }`;
    }
}
export class BinaryPool {
    recordsValue = [];
    disposed = false;
    get records() {
        return this.recordsValue;
    }
    get length() {
        return this.recordsValue.length;
    }
    get isDisposed() {
        return this.disposed;
    }
    add(data, protectedValue) {
        if (this.disposed) {
            throw invalidArgument("binary pool is disposed");
        }
        const value = data instanceof ProtectedValue
            ? data
            : ProtectedValue.fromBytes(data);
        this.recordsValue.push(new BinaryRecord(value, protectedValue));
        return this.recordsValue.length - 1;
    }
    get(reference) {
        return this.recordsValue[reference];
    }
    find(data, protectedValue) {
        const index = this.recordsValue.findIndex((record) => record.protectedValue === protectedValue &&
            equal(record.revealBytes(), data));
        return index < 0 ? undefined : index;
    }
    clone() {
        const result = new BinaryPool();
        for (const record of this.recordsValue) {
            result.recordsValue.push(record.clone());
        }
        return result;
    }
    dispose() {
        if (this.disposed) {
            return;
        }
        this.disposed = true;
        for (const record of this.recordsValue) {
            record.dispose();
        }
        this.recordsValue.length = 0;
    }
    [inspect]() {
        return `BinaryPool { records: ${this.recordsValue.length}, disposed: ${this.disposed} }`;
    }
}
export class Entry {
    id;
    title;
    username = "";
    url = "";
    overrideUrl = "";
    notes = "";
    password;
    iconId = 48;
    customIconId = KeePassUuid.ZERO;
    foregroundColor = new KeePassColor();
    backgroundColor = new KeePassColor();
    qualityCheck;
    previousParentGroupId = KeePassUuid.ZERO;
    tags = [];
    times = defaultTimes();
    fields = [];
    attachments = [];
    autoType = { defaultSequence: "", associations: [] };
    customData = new CustomData();
    history = [];
    constructor(title, id = freshUuid()) {
        this.title = title;
        this.id = id;
        this.password = ProtectedValue.fromText("");
    }
    field(key) {
        return this.fields.find((field) => field.key === key);
    }
    setField(field) {
        const index = this.fields.findIndex((existing) => existing.key === field.key);
        if (index < 0) {
            this.fields.push(field);
        }
        else {
            this.fields[index].dispose();
            this.fields[index] = field;
        }
    }
    removeField(key) {
        const index = this.fields.findIndex((field) => field.key === key);
        if (index < 0) {
            return false;
        }
        this.fields[index].dispose();
        this.fields.splice(index, 1);
        return true;
    }
    clearHistory() {
        for (const history of this.history) {
            history.dispose();
        }
        this.history.length = 0;
    }
    clone() {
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
    dispose() {
        this.password.dispose();
        for (const field of this.fields) {
            field.dispose();
        }
        for (const history of this.history) {
            history.dispose();
        }
    }
    [inspect]() {
        return `Entry { id: ${this.id.toBase64()}, titleLength: ${this.title.length}, fields: ${this.fields.length}, history: ${this.history.length} }`;
    }
}
export class Group {
    id;
    name;
    notes = "";
    iconId = 48;
    customIconId = KeePassUuid.ZERO;
    isExpanded = true;
    enableAutoType;
    enableSearching;
    defaultAutoTypeSequence = "";
    lastTopVisibleEntryId = KeePassUuid.ZERO;
    previousParentGroupId = KeePassUuid.ZERO;
    tags = [];
    times = defaultTimes();
    customData = new CustomData();
    groups = [];
    entries = [];
    constructor(name, id = freshUuid()) {
        this.name = name;
        this.id = id;
    }
    clone() {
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
    dispose() {
        for (const entry of this.entries) {
            entry.dispose();
        }
        for (const group of this.groups) {
            group.dispose();
        }
    }
    [inspect]() {
        return `Group { id: ${this.id.toBase64()}, name: ${this.name}, entries: ${this.entries.length}, groups: ${this.groups.length} }`;
    }
}
export class CustomIcon {
    id;
    data;
    name;
    lastModification;
    constructor(id, data, name, lastModification) {
        this.id = id;
        this.data = data;
        this.name = name;
        this.lastModification = lastModification;
    }
    clone() {
        return new CustomIcon(this.id, this.data.slice(), this.name, this.lastModification);
    }
    [inspect]() {
        return `CustomIcon { id: ${this.id.toBase64()}, bytes: ${this.data.length}, nameLength: ${this.name?.length ?? 0} }`;
    }
}
export class DeletedObject {
    id;
    deletedAt;
    constructor(id, deletedAt) {
        this.id = id;
        this.deletedAt = deletedAt;
    }
}
export class Metadata {
    generator = "";
    name = "";
    description = "";
    defaultUsername = "";
    settingsChanged;
    databaseNameChanged;
    databaseDescriptionChanged;
    defaultUsernameChanged;
    masterKeyChanged;
    maintenanceHistoryDays = 365;
    color = new KeePassColor();
    masterKeyChangeRec = -1;
    masterKeyChangeForce = -1;
    masterKeyChangeForceOnce = false;
    protectTitle = false;
    protectUsername = false;
    protectPassword = false;
    protectUrl = false;
    protectNotes = false;
    memoryProtection = false;
    recycleBinEnabled = true;
    recycleBinUuid = KeePassUuid.ZERO;
    recycleBinChanged;
    templatesUuid = KeePassUuid.ZERO;
    templatesChanged;
    selectedGroupUuid = KeePassUuid.ZERO;
    topVisibleGroupUuid = KeePassUuid.ZERO;
    historyMaxItems;
    historyMaxSize;
    times = defaultTimes();
    customData = new CustomData();
    customIcons = [];
    legacyBinaries = [];
}
export var MergeStrategy;
(function (MergeStrategy) {
    MergeStrategy["KeepTarget"] = "keep-target";
    MergeStrategy["PreferSource"] = "prefer-source";
    MergeStrategy["NewestModification"] = "newest-modification";
})(MergeStrategy || (MergeStrategy = {}));
function freshUuid() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return new KeePassUuid(bytes);
}
function equal(left, right) {
    return left.length === right.length &&
        left.every((value, index) => value === right[index]);
}
