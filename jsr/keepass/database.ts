import { closed, invalidArgument } from "./errors.ts";
import { KeePassUuid } from "./primitives.ts";
import { VariantDictionary } from "./variant_dictionary.ts";
import {
  BinaryPool,
  CustomData,
  Entry,
  Group,
  MergeStrategy,
  Metadata,
} from "./metadata.ts";
import {
  entriesByPath,
  findEntryByPath,
  findGroupByPath,
  PathOptions,
} from "./path.ts";

const inspect = Symbol.for("nodejs.util.inspect.custom");

/** Mutable in-memory KeePass database and its owned resources. */
export class Database {
  /** Database metadata. */
  public meta: Metadata = new Metadata();
  /** Root group of the database tree. */
  public root: Group = new Group("Root");
  /** UUIDs and deletion times of deleted objects. */
  public readonly deletedObjects: Array<
    { id: KeePassUuid; deletedAt: number }
  > = [];
  /** Pool containing attachment data owned by this database. */
  public readonly binaryPool: BinaryPool;
  /** Public custom data. */
  public publicCustomData: CustomData = new CustomData();
  /** Typed public custom data from the file header. */
  public typedPublicCustomData: VariantDictionary = new VariantDictionary();
  /** Whether the loaded document can be saved without losing data. */
  public canSaveLosslessly = true;
  private disposed = false;

  /**
   * Creates an empty database.
   *
   * @param binaryPool Attachment pool to own; defaults to an empty pool.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * const database = new Database();
   * ```
   */
  public constructor(binaryPool: BinaryPool = new BinaryPool()) {
    this.binaryPool = binaryPool;
  }

  /**
   * Whether this database has been disposed.
   *
   * @returns True after disposal.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().isDisposed;
   * ```
   */
  public get isDisposed(): boolean {
    return this.disposed;
  }

  /**
   * Alias for `isDisposed` (vael:keepass-aligned).
   *
   * @returns True after disposal.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().closed;
   * ```
   */
  public get closed(): boolean {
    return this.disposed;
  }

  /** Rejects operations on a disposed database. */
  private assertOpen(): void {
    if (this.disposed) throw closed();
  }

  /**
   * Finds an entry by UUID.
   *
   * @param id Entry UUID.
   * @returns Matching entry, or undefined.
   * @throws {KeePassError} If the database is closed.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * const db = new Database();
   * db.findEntry(db.root.id);
   * ```
   */
  public findEntry(id: KeePassUuid): Entry | undefined {
    this.assertOpen();
    return findEntry(this.root, id);
  }

  /**
   * Finds a group by UUID.
   *
   * @param id Group UUID.
   * @returns Matching group, or undefined.
   * @throws {KeePassError} If the database is closed.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * const db = new Database();
   * db.findGroup(db.root.id);
   * ```
   */
  public findGroup(id: KeePassUuid): Group | undefined {
    this.assertOpen();
    return findGroup(this.root, id);
  }

  /**
   * Visits groups and entries in tree order.
   *
   * @param onGroup Called for each group.
   * @param onEntry Called for each entry.
   * @throws {KeePassError} If closed or the tree is cyclic, shared, or deeper than 256.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().walk(() => {}, () => {});
   * ```
   */
  public walk(
    onGroup: (group: Group) => void,
    onEntry: (entry: Entry) => void,
  ): void {
    this.assertOpen();
    validateTree(this.root);
    walkGroup(this.root, onGroup, onEntry);
  }

  /**
   * Finds a group by path.
   *
   * @param path Group path.
   * @param options Path comparison options.
   * @returns Matching group, or undefined.
   * @throws {KeePassError} If the database is closed or the tree is invalid.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().findGroupByPath("Root");
   * ```
   */
  public findGroupByPath(
    path: string,
    options: PathOptions = PathOptions.default(),
  ): Group | undefined {
    this.assertOpen();
    return findGroupByPath(this, path, options);
  }

  /**
   * Finds an entry by path.
   *
   * @param path Entry path.
   * @param options Path comparison options.
   * @returns Matching entry, or undefined.
   * @throws {KeePassError} If the database is closed or the tree is invalid.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().findEntryByPath("Root/example");
   * ```
   */
  public findEntryByPath(
    path: string,
    options: PathOptions = PathOptions.default(),
  ): Entry | undefined {
    this.assertOpen();
    return findEntryByPath(this, path, options);
  }

  /**
   * Finds entries under a group path.
   *
   * @param path Group path prefix.
   * @param options Path comparison options.
   * @returns Matching entries.
   * @throws {KeePassError} If the database is closed or the tree is invalid.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().entriesByPathPrefix("Root");
   * ```
   */
  public entriesByPathPrefix(
    path: string,
    options: PathOptions = PathOptions.default(),
  ): Entry[] {
    this.assertOpen();
    return entriesByPath(this, path, options);
  }

  /**
   * Removes and disposes a direct child entry.
   *
   * @param group Parent group.
   * @param id Entry UUID.
   * @returns Whether an entry was removed.
   * @throws {KeePassError} If the database is closed.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * const db = new Database();
   * db.removeEntry(db.root, db.root.id);
   * ```
   */
  public removeEntry(group: Group, id: KeePassUuid): boolean {
    this.assertOpen();
    const index = group.entries.findIndex((entry) => uuidEqual(entry.id, id));
    if (index < 0) {
      return false;
    }
    group.entries.splice(index, 1).forEach((entry) => entry.dispose());
    return true;
  }

  /**
   * Removes and disposes a direct child group.
   *
   * @param parent Parent group.
   * @param id Group UUID.
   * @returns Whether a group was removed.
   * @throws {KeePassError} If the database is closed.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * const db = new Database();
   * db.removeGroup(db.root, db.root.id);
   * ```
   */
  public removeGroup(parent: Group, id: KeePassUuid): boolean {
    this.assertOpen();
    const index = parent.groups.findIndex((group) => uuidEqual(group.id, id));
    if (index < 0) {
      return false;
    }
    parent.groups.splice(index, 1).forEach((group) => group.dispose());
    return true;
  }

  /**
   * Clears and disposes entry history.
   *
   * @param entry Entry whose history is cleared.
   * @throws {KeePassError} If the database is closed.
   * @example
   * ```ts
   * import { Database, Entry } from "@neotales/keepass";
   * new Database().clearHistory(new Entry());
   * ```
   */
  public clearHistory(entry: Entry): void {
    this.assertOpen();
    entry.clearHistory();
  }

  /**
   * Merges source objects by UUID and strategy while preserving target-only
   * descendants and history. Replacing a live entry keeps distinct target
   * snapshots and adds source snapshots; snapshot deduplication compares
   * content as well as UUID, so multiple versions may share an ID. This is
   * intentionally unlike Rust's wholesale entry replacement.
   *
   * @param source Database to merge from.
   * @param strategy Conflict strategy; defaults to keeping the target.
   * @throws {KeePassError} If either database is closed, a tree is invalid, or an attachment reference is invalid.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().mergeFrom(new Database());
   * ```
   */
  public mergeFrom(
    source: Database,
    strategy: MergeStrategy = MergeStrategy.KeepTarget,
  ): void {
    if (this.disposed || source.disposed) {
      throw closed();
    }
    validateTree(this.root);
    validateTree(source.root);
    validateAttachments(source.root, source.binaryPool.length);
    const references = Array.from<number | undefined>({
      length: source.binaryPool.length,
    });
    mergeGroup(
      this.root,
      source.root,
      strategy,
      this.binaryPool,
      source.binaryPool,
      references,
    );
  }

  /**
   * Copies the database and its owned data.
   *
   * @returns Independent database copy.
   * @throws {KeePassError} If closed or the tree is invalid.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * const copy = new Database().copy();
   * ```
   */
  public copy(): Database {
    this.assertOpen();
    validateTree(this.root);
    const result = new Database(this.binaryPool.clone());
    result.meta = copyMetadata(this.meta);
    result.root = this.root.clone();
    result.deletedObjects.push(
      ...this.deletedObjects.map((item) => ({
        id: item.id,
        deletedAt: item.deletedAt,
      })),
    );
    result.publicCustomData = this.publicCustomData.clone();
    result.typedPublicCustomData = new VariantDictionary(
      this.typedPublicCustomData.items,
    );
    result.canSaveLosslessly = this.canSaveLosslessly;
    return result;
  }

  /**
   * Disposes owned secrets and attachment data; repeated calls are safe.
   *
   * @throws {KeePassError} If disposing an owned value fails.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().dispose();
   * ```
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    disposeGroupTree(this.root);
    this.binaryPool.dispose();
  }

  /**
   * Disposes the database using the explicit resource-management protocol.
   *
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database()[Symbol.dispose]();
   * ```
   */
  public [Symbol.dispose](): void {
    this.dispose();
  }

  /**
   * Redacted serialization: never emits titles, fields, or binary contents.
   *
   * @returns Redacted placeholder.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().toJSON();
   * ```
   */
  public toJSON(): string {
    return "[REDACTED]";
  }
  /**
   * Returns a redacted display string.
   *
   * @returns Redacted database description.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * new Database().toString();
   * ```
   */
  public toString(): string {
    return "Database { [REDACTED] }";
  }

  /**
   * Returns a diagnostic summary without entry contents.
   *
   * @returns Root UUID, entry and binary counts, and disposal state.
   * @throws {KeePassError} If the group tree is cyclic, shared, or too deep.
   * @example
   * ```ts
   * import { Database } from "@neotales/keepass";
   * const db = new Database();
   * db[Symbol.for("nodejs.util.inspect.custom") as keyof Database];
   * ```
   */
  public [inspect](): string {
    return `Database { root: ${this.root.id.toBase64()}, entries: ${
      countEntries(this.root)
    }, binaries: ${this.binaryPool.length}, disposed: ${this.disposed} }`;
  }
}

export { MergeStrategy };
export type KeePassDatabase = Database;

function copyMetadata(source: Metadata): Metadata {
  const result = new Metadata();
  Object.assign(result, source, {
    times: { ...source.times },
    customData: source.customData.clone(),
    customIcons: source.customIcons.map((icon) => icon.clone()),
    legacyBinaries: source.legacyBinaries.map((binary) =>
      Uint8Array.from(binary)
    ),
  });
  return result;
}

function walkGroup(
  group: Group,
  onGroup: (group: Group) => void,
  onEntry: (entry: Entry) => void,
): void {
  onGroup(group);
  for (const entry of group.entries) {
    onEntry(entry);
  }
  for (const child of group.groups) {
    walkGroup(child, onGroup, onEntry);
  }
}

function countEntries(group: Group): number {
  let count = 0;
  const seen = new Set<Group>();
  const groups: Array<{ group: Group; depth: number }> = [{ group, depth: 0 }];
  while (groups.length) {
    const { group: current, depth } = groups.pop()!;
    if (depth > 256 || seen.has(current)) {
      throw invalidArgument("model tree is cyclic, shared, or too deep");
    }
    seen.add(current);
    count += current.entries.length;
    for (const child of current.groups) {
      groups.push({ group: child, depth: depth + 1 });
    }
  }
  return count;
}

// Public arrays can be edited directly. Reject non-tree ownership and excessive
// nesting before any recursive operation can overflow or loop indefinitely.
function validateTree(root: Group): void {
  const seenGroups = new Set<Group>();
  const seenEntries = new Set<Entry>();
  const groups: Array<{ group: Group; depth: number }> = [{
    group: root,
    depth: 0,
  }];
  while (groups.length > 0) {
    const { group, depth } = groups.pop()!;
    if (depth > 256 || seenGroups.has(group)) {
      throw invalidArgument("model tree is cyclic, shared, or too deep");
    }
    seenGroups.add(group);
    for (const entry of group.entries) {
      validateHistory(entry, seenEntries);
    }
    for (const child of group.groups) {
      groups.push({ group: child, depth: depth + 1 });
    }
  }
}

function validateHistory(entry: Entry, seen: Set<Entry>): void {
  const stack: Array<{ entry: Entry; depth: number }> = [{ entry, depth: 0 }];
  while (stack.length) {
    const current = stack.pop()!;
    if (current.depth > 256 || seen.has(current.entry)) {
      throw invalidArgument("entry history is cyclic, shared, or too deep");
    }
    seen.add(current.entry);
    for (const history of current.entry.history) {
      stack.push({ entry: history, depth: current.depth + 1 });
    }
  }
}

function validateAttachments(group: Group, binaryCount: number): void {
  const stack = [group];
  while (stack.length) {
    const current = stack.pop()!;
    for (const entry of current.entries) {
      validateEntryAttachments(entry, binaryCount);
    }
    for (const child of current.groups) stack.push(child);
  }
}

function validateEntryAttachments(entry: Entry, binaryCount: number): void {
  const stack = [entry];
  while (stack.length) {
    const current = stack.pop()!;
    if (
      current.attachments.some(({ reference }) =>
        !Number.isInteger(reference) || reference < 0 ||
        reference >= binaryCount
      )
    ) {
      throw invalidArgument("source attachment reference is invalid");
    }
    for (const history of current.history) stack.push(history);
  }
}

function disposeGroupTree(root: Group): void {
  const groups = [root];
  const seenGroups = new Set<Group>();
  const seenEntries = new Set<Entry>();
  while (groups.length) {
    const group = groups.pop()!;
    if (seenGroups.has(group)) continue;
    seenGroups.add(group);
    for (const entry of group.entries) {
      if (seenEntries.has(entry)) continue;
      seenEntries.add(entry);
      disposeEntryTree(entry);
    }
    for (const child of group.groups) groups.push(child);
  }
}

function disposeEntryTree(root: Entry): void {
  const stack = [root];
  const seen = new Set<Entry>();
  while (stack.length) {
    const entry = stack.pop()!;
    if (seen.has(entry)) continue;
    seen.add(entry);
    entry.password.dispose();
    for (const field of entry.fields) field.dispose();
    for (const history of entry.history) stack.push(history);
  }
}

function findEntry(group: Group, id: KeePassUuid): Entry | undefined {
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

function findGroup(group: Group, id: KeePassUuid): Group | undefined {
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

function mergeGroup(
  target: Group,
  source: Group,
  strategy: MergeStrategy,
  pool: BinaryPool,
  sourcePool: BinaryPool,
  references: Array<number | undefined>,
): void {
  for (const sourceEntry of source.entries) {
    const index = target.entries.findIndex((entry) =>
      uuidEqual(entry.id, sourceEntry.id)
    );
    if (index < 0) {
      target.entries.push(
        remapEntry(sourceEntry, pool, sourcePool, references),
      );
    } else if (
      shouldReplace(
        target.entries[index].times.modified,
        sourceEntry.times.modified,
        strategy,
      )
    ) {
      const previous = target.entries[index];
      const replacement = remapEntry(
        sourceEntry,
        pool,
        sourcePool,
        references,
      );
      const historyIndex = new Map<string, Entry[]>();
      for (const snapshot of replacement.history) {
        addHistoryCandidate(historyIndex, snapshot);
      }
      for (const history of previous.history) {
        const candidates = historyIndex.get(historyDiscriminator(history)) ??
          [];
        if (
          candidates.some((candidate) =>
            equivalentSnapshot(candidate, history, pool)
          )
        ) continue;
        const snapshot = history.clone();
        replacement.history.push(snapshot);
        addHistoryCandidate(historyIndex, snapshot);
      }
      previous.dispose();
      target.entries[index] = replacement;
    }
  }
  for (const sourceGroup of source.groups) {
    const index = target.groups.findIndex((group) =>
      uuidEqual(group.id, sourceGroup.id)
    );
    if (index < 0) {
      target.groups.push(remapGroup(sourceGroup, pool, sourcePool, references));
    } else {
      if (
        shouldReplace(
          target.groups[index].times.modified,
          sourceGroup.times.modified,
          strategy,
        )
      ) {
        const old = target.groups[index];
        const replacement = sourceGroup.clone();
        Object.assign(old, replacement, {
          groups: old.groups,
          entries: old.entries,
        });
        replacement.dispose();
      }
      mergeGroup(
        target.groups[index],
        sourceGroup,
        strategy,
        pool,
        sourcePool,
        references,
      );
    }
  }
}

function equivalentSnapshot(
  left: Entry,
  right: Entry,
  pool: BinaryPool,
): boolean {
  if (
    !uuidEqual(left.id, right.id) ||
    left.title !== right.title ||
    left.username !== right.username ||
    left.url !== right.url ||
    left.overrideUrl !== right.overrideUrl ||
    left.notes !== right.notes ||
    left.iconId !== right.iconId ||
    !uuidEqual(left.customIconId, right.customIconId) ||
    !uuidEqual(left.previousParentGroupId, right.previousParentGroupId) ||
    left.qualityCheck !== right.qualityCheck ||
    !sameStrings(left.tags, right.tags) ||
    !sameTimes(left.times, right.times) ||
    !sameColor(left.foregroundColor.rgb, right.foregroundColor.rgb) ||
    !sameColor(left.backgroundColor.rgb, right.backgroundColor.rgb) ||
    !sameAutoType(left.autoType, right.autoType) ||
    !sameCustomData(left.customData, right.customData) ||
    !sameSecret(left.password, right.password) ||
    left.fields.length !== right.fields.length ||
    left.attachments.length !== right.attachments.length ||
    left.history.length !== right.history.length
  ) {
    return false;
  }
  for (let index = 0; index < left.fields.length; index++) {
    const leftField = left.fields[index];
    const rightField = right.fields[index];
    if (
      leftField.key !== rightField.key ||
      leftField.protectedValue !== rightField.protectedValue ||
      leftField.protectInMemory !== rightField.protectInMemory ||
      !sameSecret(leftField.value, rightField.value)
    ) return false;
  }
  for (let index = 0; index < left.attachments.length; index++) {
    const leftAttachment = left.attachments[index];
    const rightAttachment = right.attachments[index];
    const leftRecord = pool.get(leftAttachment.reference);
    const rightRecord = pool.get(rightAttachment.reference);
    if (
      leftAttachment.name !== rightAttachment.name ||
      leftRecord === undefined ||
      rightRecord === undefined ||
      leftRecord.protectedValue !== rightRecord.protectedValue ||
      !sameSecret(leftRecord, rightRecord)
    ) return false;
  }
  for (let index = 0; index < left.history.length; index++) {
    if (!equivalentSnapshot(left.history[index], right.history[index], pool)) {
      return false;
    }
  }
  return true;
}

function sameSecret(
  left: { revealBytes(): Uint8Array },
  right: { revealBytes(): Uint8Array },
): boolean {
  const leftBytes = left.revealBytes();
  const rightBytes = right.revealBytes();
  try {
    return leftBytes.length === rightBytes.length &&
      leftBytes.every((byte, index) => byte === rightBytes[index]);
  } finally {
    leftBytes.fill(0);
    rightBytes.fill(0);
  }
}

function historyDiscriminator(entry: Entry): string {
  return [
    entry.id.toBase64(),
    entry.times.modified,
    entry.title.length,
    entry.username.length,
    entry.url.length,
    entry.overrideUrl.length,
    entry.notes.length,
    entry.password.length,
    entry.fields.length,
    entry.attachments.length,
    entry.history.length,
    entry.tags.length,
    entry.autoType.associations.length,
    entry.customData.items.length,
  ].join(":");
}

function addHistoryCandidate(index: Map<string, Entry[]>, entry: Entry): void {
  const key = historyDiscriminator(entry);
  const candidates = index.get(key);
  if (candidates === undefined) index.set(key, [entry]);
  else candidates.push(entry);
}

function sameStrings(
  left: readonly string[],
  right: readonly string[],
): boolean {
  return left.length === right.length &&
    left.every((value, index) => value === right[index]);
}

function sameTimes(
  left: Entry["times"],
  right: Entry["times"],
): boolean {
  return left.created === right.created &&
    left.modified === right.modified &&
    left.accessed === right.accessed &&
    left.expires === right.expires &&
    left.expiresEnabled === right.expiresEnabled &&
    left.usageCount === right.usageCount &&
    left.locationChanged === right.locationChanged;
}

function sameColor(
  left: readonly number[] | undefined,
  right: readonly number[] | undefined,
): boolean {
  return left === undefined || right === undefined
    ? left === right
    : left.length === right.length &&
      left.every((value, index) => value === right[index]);
}

function sameAutoType(
  left: Entry["autoType"],
  right: Entry["autoType"],
): boolean {
  return left.enabled === right.enabled &&
    left.obfuscated === right.obfuscated &&
    left.defaultSequence === right.defaultSequence &&
    left.associations.length === right.associations.length &&
    left.associations.every((association, index) =>
      association.window === right.associations[index].window &&
      association.keystrokes === right.associations[index].keystrokes
    );
}

function sameCustomData(
  left: Entry["customData"],
  right: Entry["customData"],
): boolean {
  return left.items.length === right.items.length &&
    left.items.every((item, index) => {
      const candidate = right.items[index];
      return item.key === candidate.key &&
        item.value === candidate.value &&
        item.lastModification === candidate.lastModification;
    });
}

function remapGroup(
  source: Group,
  pool: BinaryPool,
  sourcePool: BinaryPool,
  references: Array<number | undefined>,
): Group {
  const result = source.clone();
  for (const entry of result.entries) {
    remapEntryInPlace(entry, pool, sourcePool, references);
  }
  for (const group of result.groups) {
    remapGroupInPlace(group, pool, sourcePool, references);
  }
  return result;
}

function remapGroupInPlace(
  group: Group,
  pool: BinaryPool,
  sourcePool: BinaryPool,
  references: Array<number | undefined>,
): void {
  for (const entry of group.entries) {
    remapEntryInPlace(entry, pool, sourcePool, references);
  }
  for (const child of group.groups) {
    remapGroupInPlace(child, pool, sourcePool, references);
  }
}

function remapEntry(
  source: Entry,
  pool: BinaryPool,
  sourcePool: BinaryPool,
  references: Array<number | undefined>,
): Entry {
  const result = source.clone();
  remapEntryInPlace(result, pool, sourcePool, references);
  return result;
}

function remapEntryInPlace(
  entry: Entry,
  pool: BinaryPool,
  sourcePool: BinaryPool,
  references: Array<number | undefined>,
): void {
  for (const attachment of entry.attachments) {
    attachment.reference = remapBinary(
      attachment.reference,
      pool,
      sourcePool,
      references,
    );
  }
  for (const history of entry.history) {
    remapEntryInPlace(history, pool, sourcePool, references);
  }
}

function remapBinary(
  reference: number,
  pool: BinaryPool,
  sourcePool: BinaryPool,
  references: Array<number | undefined>,
): number {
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
  } finally {
    data.fill(0);
  }
}

function uuidEqual(left: KeePassUuid, right: KeePassUuid): boolean {
  return left.bytes.length === right.bytes.length &&
    left.bytes.every((value, index) => value === right.bytes[index]);
}

function shouldReplace(
  target: number,
  source: number,
  strategy: MergeStrategy,
): boolean {
  if (strategy === MergeStrategy.KeepTarget) {
    return false;
  }
  if (strategy === MergeStrategy.PreferSource) {
    return true;
  }
  return source > target;
}
