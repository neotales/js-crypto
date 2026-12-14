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
    [Symbol.dispose]() { this.dispose(); }
    toJSON() { return "[REDACTED]"; }
    toString() { return "[REDACTED]"; }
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
    [Symbol.dispose]() { this.dispose(); }
    toJSON() { return "[REDACTED]"; }
    toString() { return "[REDACTED]"; }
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
        for (let index = 0; index < this.recordsValue.length; index++) {
            const record = this.recordsValue[index];
            if (record.protectedValue !== protectedValue)
                continue;
            // Compare inside withRevealedBytes so the revealed copy is wiped immediately.
            const matches = record.value.withRevealedBytes((bytes) => equal(bytes, data));
            if (matches)
                return index;
        }
        return undefined;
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
    [Symbol.dispose]() { this.dispose(); }
    toJSON() { return "[REDACTED]"; }
    toString() { return "[REDACTED]"; }
    [inspect]() {
        return `BinaryPool { records: ${this.recordsValue.length}, disposed: ${this.disposed} }`;
    }
}
export class Entry {
    id;
    titleValue;
    usernameValue = "";
    urlValue = "";
    overrideUrl = "";
    notesValue = "";
    passwordValue;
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
        this.titleValue = title;
        this.id = id;
        this.passwordValue = ProtectedValue.fromText("");
    }
    get title() {
        return this.titleValue;
    }
    set title(value) {
        this.setTextProjection("Title", value);
    }
    get username() {
        return this.usernameValue;
    }
    set username(value) {
        this.setTextProjection("UserName", value);
    }
    get url() {
        return this.urlValue;
    }
    set url(value) {
        this.setTextProjection("URL", value);
    }
    get notes() {
        return this.notesValue;
    }
    set notes(value) {
        this.setTextProjection("Notes", value);
    }
    get password() {
        return this.passwordValue;
    }
    set password(value) {
        this.setPassword(value);
    }
    /** Updates the canonical Title field and immediately refreshes path lookup. */
    setTitle(value) {
        this.title = value;
    }
    /** Updates the canonical UserName field and its projection. */
    setUsername(value) {
        this.username = value;
    }
    /** Updates the canonical URL field and its projection. */
    setUrl(value) {
        this.url = value;
    }
    /** Updates the canonical Notes field and its projection. */
    setNotes(value) {
        this.notes = value;
    }
    /**
     * Updates the canonical Password field and live projection with independent
     * copies. Existing field protection flags are retained and the input remains
     * caller-owned.
     */
    setPassword(value) {
        const field = this.fields.find((item) => item.key === "Password");
        const projection = value.clone();
        if (field !== undefined) {
            const replacement = value.clone();
            const index = this.fields.indexOf(field);
            this.fields[index] = new Field("Password", replacement, field.protectedValue, field.protectInMemory);
            field.dispose();
        }
        this.passwordValue.dispose();
        this.passwordValue = projection;
    }
    setTextProjection(key, value) {
        const field = this.fields.find((item) => item.key === key);
        if (field !== undefined && field.value.revealText() !== value) {
            this.setField(new Field(key, ProtectedValue.fromText(value), field.protectedValue, field.protectInMemory));
        }
        if (key === "Title")
            this.titleValue = value;
        else if (key === "UserName")
            this.usernameValue = value;
        else if (key === "URL")
            this.urlValue = value;
        else
            this.notesValue = value;
    }
    field(key) {
        return this.fields.find((field) => field.key === key);
    }
    /**
     * Takes ownership of `field`, replacing any field with the same key. Known
     * string fields immediately update their live projection; password projection
     * receives an independent value copy. Replacing an existing field disposes
     * the previous field value.
     */
    setField(field) {
        const index = this.fields.findIndex((existing) => existing.key === field.key);
        const previous = index < 0 ? undefined : this.fields[index];
        if (previous === field)
            return;
        const replacement = this.fields.some((existing) => existing !== previous && existing.value === field.value) || previous?.value === field.value
            ? field.clone()
            : field;
        let projection;
        if (field.key === "Password")
            projection = replacement.value.clone();
        const projectedText = field.key === "Title" || field.key === "UserName" ||
            field.key === "URL" || field.key === "Notes"
            ? replacement.value.revealText()
            : undefined;
        if (index < 0) {
            this.fields.push(replacement);
        }
        else {
            this.fields[index] = replacement;
            previous.dispose();
        }
        if (projectedText !== undefined) {
            if (field.key === "Title")
                this.titleValue = projectedText;
            else if (field.key === "UserName")
                this.usernameValue = projectedText;
            else if (field.key === "URL")
                this.urlValue = projectedText;
            else
                this.notesValue = projectedText;
        }
        else if (projection !== undefined) {
            this.passwordValue.dispose();
            this.passwordValue = projection;
        }
    }
    /**
     * Removes and disposes a field. Removing a standard field also clears its
     * projection so a later serializer fallback cannot restore the removed value.
     */
    removeField(key) {
        const index = this.fields.findIndex((field) => field.key === key);
        if (index < 0) {
            return false;
        }
        this.fields[index].dispose();
        this.fields.splice(index, 1);
        if (key === "Title")
            this.titleValue = "";
        else if (key === "UserName")
            this.usernameValue = "";
        else if (key === "URL")
            this.urlValue = "";
        else if (key === "Notes")
            this.notesValue = "";
        else if (key === "Password") {
            this.passwordValue.dispose();
            this.passwordValue = ProtectedValue.fromText("");
        }
        return true;
    }
    clearHistory() {
        disposeEntries(this.history);
        this.history.length = 0;
    }
    clone() {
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
    dispose() {
        disposeEntries([this]);
    }
    [Symbol.dispose]() { this.dispose(); }
    toJSON() { return "[REDACTED]"; }
    toString() { return "[REDACTED]"; }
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
    dispose() {
        disposeGroups([this]);
    }
    [Symbol.dispose]() { this.dispose(); }
    toJSON() { return "[REDACTED]"; }
    toString() { return "[REDACTED]"; }
    [inspect]() {
        return `Group { id: ${this.id.toBase64()}, name: ${this.name}, entries: ${this.entries.length}, groups: ${this.groups.length} }`;
    }
}
const MAX_MODEL_DEPTH = 256;
function validateEntryTree(root) {
    validateEntryGraph(root, new Set());
}
function validateEntryGraph(root, seen) {
    const stack = [{
            entry: root,
            depth: 0,
        }];
    while (stack.length > 0) {
        const { entry, depth } = stack.pop();
        if (depth > MAX_MODEL_DEPTH || seen.has(entry)) {
            throw invalidArgument("entry history is cyclic, shared, or too deep");
        }
        seen.add(entry);
        for (const history of entry.history) {
            stack.push({ entry: history, depth: depth + 1 });
        }
    }
}
function validateGroupTree(root) {
    const seenGroups = new Set();
    const seenEntries = new Set();
    const groups = [{
            group: root,
            depth: 0,
        }];
    while (groups.length > 0) {
        const { group, depth } = groups.pop();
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
function disposeEntries(roots) {
    const seen = new Set();
    const stack = [...roots];
    while (stack.length > 0) {
        const entry = stack.pop();
        if (seen.has(entry))
            continue;
        seen.add(entry);
        entry.password.dispose();
        for (const field of entry.fields)
            field.dispose();
        for (const history of entry.history)
            stack.push(history);
    }
}
function disposeGroups(roots) {
    const seen = new Set();
    const entries = [];
    const stack = [...roots];
    while (stack.length > 0) {
        const group = stack.pop();
        if (seen.has(group))
            continue;
        seen.add(group);
        for (const entry of group.entries)
            entries.push(entry);
        for (const child of group.groups)
            stack.push(child);
    }
    disposeEntries(entries);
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
        this.data = Uint8Array.from(data);
    }
    clone() {
        return new CustomIcon(this.id, Uint8Array.from(this.data), this.name, this.lastModification);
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
