import { invalidArgument } from "./errors.js";
import { VariantDictionary } from "./variant_dictionary.js";
import { BinaryPool, CustomData, Group, MergeStrategy, Metadata, } from "./metadata.js";
import { entriesByPath, findEntryByPath, findGroupByPath, PathOptions, } from "./path.js";
const inspect = Symbol.for("nodejs.util.inspect.custom");
export class Database {
    meta = new Metadata();
    root = new Group("Root");
    deletedObjects = [];
    binaryPool;
    publicCustomData = new CustomData();
    typedPublicCustomData = new VariantDictionary();
    canSaveLosslessly = true;
    disposed = false;
    constructor(binaryPool = new BinaryPool()) {
        this.binaryPool = binaryPool;
    }
    get isDisposed() {
        return this.disposed;
    }
    findEntry(id) {
        return findEntry(this.root, id);
    }
    findGroup(id) {
        return findGroup(this.root, id);
    }
    walk(onGroup, onEntry) {
        walkGroup(this.root, onGroup, onEntry);
    }
    findGroupByPath(path, options = PathOptions.default()) {
        return findGroupByPath(this, path, options);
    }
    findEntryByPath(path, options = PathOptions.default()) {
        return findEntryByPath(this, path, options);
    }
    entriesByPathPrefix(path, options = PathOptions.default()) {
        return entriesByPath(this, path, options);
    }
    removeEntry(group, id) {
        const index = group.entries.findIndex((entry) => uuidEqual(entry.id, id));
        if (index < 0) {
            return false;
        }
        group.entries.splice(index, 1).forEach((entry) => entry.dispose());
        return true;
    }
    removeGroup(parent, id) {
        const index = parent.groups.findIndex((group) => uuidEqual(group.id, id));
        if (index < 0) {
            return false;
        }
        parent.groups.splice(index, 1).forEach((group) => group.dispose());
        return true;
    }
    clearHistory(entry) {
        entry.clearHistory();
    }
    mergeFrom(source, strategy = MergeStrategy.KeepTarget) {
        if (this.disposed || source.disposed) {
            throw invalidArgument("database is disposed");
        }
        const references = Array.from({
            length: source.binaryPool.length,
        });
        mergeGroup(this.root, source.root, strategy, this.binaryPool, source.binaryPool, references);
    }
    copy() {
        const result = new Database(this.binaryPool.clone());
        result.meta = copyMetadata(this.meta);
        result.root = this.root.clone();
        result.deletedObjects.push(...this.deletedObjects.map((item) => ({
            id: item.id,
            deletedAt: item.deletedAt,
        })));
        result.publicCustomData = this.publicCustomData.clone();
        result.typedPublicCustomData = new VariantDictionary(this.typedPublicCustomData.items);
        result.canSaveLosslessly = this.canSaveLosslessly;
        return result;
    }
    dispose() {
        if (this.disposed) {
            return;
        }
        this.disposed = true;
        this.root.dispose();
        this.binaryPool.dispose();
    }
    [inspect]() {
        return `Database { root: ${this.root.id.toBase64()}, entries: ${countEntries(this.root)}, binaries: ${this.binaryPool.length}, disposed: ${this.disposed} }`;
    }
}
export { MergeStrategy };
function copyMetadata(source) {
    const result = new Metadata();
    Object.assign(result, source, {
        times: { ...source.times },
        customData: source.customData.clone(),
        customIcons: source.customIcons.map((icon) => icon.clone()),
        legacyBinaries: source.legacyBinaries.map((binary) => binary.slice()),
    });
    return result;
}
function walkGroup(group, onGroup, onEntry) {
    onGroup(group);
    for (const entry of group.entries) {
        onEntry(entry);
    }
    for (const child of group.groups) {
        walkGroup(child, onGroup, onEntry);
    }
}
function countEntries(group) {
    return group.entries.length +
        group.groups.reduce((total, child) => total + countEntries(child), 0);
}
function findEntry(group, id) {
    for (const entry of group.entries) {
        if (uuidEqual(entry.id, id)) {
            return entry;
        }
    }
    for (const child of group.groups) {
        const result = findEntry(child, id);
        if (result !== undefined) {
            return result;
        }
    }
    return undefined;
}
function findGroup(group, id) {
    if (uuidEqual(group.id, id)) {
        return group;
    }
    for (const child of group.groups) {
        const result = findGroup(child, id);
        if (result !== undefined) {
            return result;
        }
    }
    return undefined;
}
function mergeGroup(target, source, strategy, pool, sourcePool, references) {
    for (const sourceEntry of source.entries) {
        const index = target.entries.findIndex((entry) => uuidEqual(entry.id, sourceEntry.id));
        if (index < 0) {
            target.entries.push(remapEntry(sourceEntry, pool, sourcePool, references));
        }
        else if (shouldReplace(target.entries[index].times.modified, sourceEntry.times.modified, strategy)) {
            target.entries[index].dispose();
            target.entries[index] = remapEntry(sourceEntry, pool, sourcePool, references);
        }
    }
    for (const sourceGroup of source.groups) {
        const index = target.groups.findIndex((group) => uuidEqual(group.id, sourceGroup.id));
        if (index < 0) {
            target.groups.push(remapGroup(sourceGroup, pool, sourcePool, references));
        }
        else {
            if (shouldReplace(target.groups[index].times.modified, sourceGroup.times.modified, strategy)) {
                target.groups[index].dispose();
                target.groups[index] = remapGroup(sourceGroup, pool, sourcePool, references);
            }
            mergeGroup(target.groups[index], sourceGroup, strategy, pool, sourcePool, references);
        }
    }
}
function remapGroup(source, pool, sourcePool, references) {
    const result = source.clone();
    for (const entry of result.entries) {
        remapEntryInPlace(entry, pool, sourcePool, references);
    }
    for (const group of result.groups) {
        remapGroupInPlace(group, pool, sourcePool, references);
    }
    return result;
}
function remapGroupInPlace(group, pool, sourcePool, references) {
    for (const entry of group.entries) {
        remapEntryInPlace(entry, pool, sourcePool, references);
    }
    for (const child of group.groups) {
        remapGroupInPlace(child, pool, sourcePool, references);
    }
}
function remapEntry(source, pool, sourcePool, references) {
    const result = source.clone();
    remapEntryInPlace(result, pool, sourcePool, references);
    return result;
}
function remapEntryInPlace(entry, pool, sourcePool, references) {
    for (const attachment of entry.attachments) {
        attachment.reference = remapBinary(attachment.reference, pool, sourcePool, references);
    }
    for (const history of entry.history) {
        remapEntryInPlace(history, pool, sourcePool, references);
    }
}
function remapBinary(reference, pool, sourcePool, references) {
    const existing = references[reference];
    if (existing !== undefined) {
        return existing;
    }
    const record = sourcePool.records[reference];
    if (record === undefined) {
        throw invalidArgument("source attachment reference is invalid");
    }
    const data = record.revealBytes();
    try {
        const result = pool.find(data, record.protectedValue) ??
            pool.add(data, record.protectedValue);
        references[reference] = result;
        return result;
    }
    finally {
        data.fill(0);
    }
}
function uuidEqual(left, right) {
    return left.bytes.length === right.bytes.length &&
        left.bytes.every((value, index) => value === right.bytes[index]);
}
function shouldReplace(target, source, strategy) {
    if (strategy === MergeStrategy.KeepTarget) {
        return false;
    }
    if (strategy === MergeStrategy.PreferSource) {
        return true;
    }
    return source > target;
}
