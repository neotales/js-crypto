import { invalidArgument } from "./errors.ts";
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

export class Database {
  public meta: Metadata = new Metadata();
  public root: Group = new Group("Root");
  public readonly deletedObjects: Array<
    { id: KeePassUuid; deletedAt: number }
  > = [];
  public readonly binaryPool: BinaryPool;
  public publicCustomData: CustomData = new CustomData();
  public typedPublicCustomData: VariantDictionary = new VariantDictionary();
  public canSaveLosslessly = true;
  private disposed = false;

  public constructor(binaryPool: BinaryPool = new BinaryPool()) {
    this.binaryPool = binaryPool;
  }

  public get isDisposed(): boolean {
    return this.disposed;
  }

  public findEntry(id: KeePassUuid): Entry | undefined {
    return findEntry(this.root, id);
  }

  public findGroup(id: KeePassUuid): Group | undefined {
    return findGroup(this.root, id);
  }

  public walk(
    onGroup: (group: Group) => void,
    onEntry: (entry: Entry) => void,
  ): void {
    walkGroup(this.root, onGroup, onEntry);
  }

  public findGroupByPath(
    path: string,
    options: PathOptions = PathOptions.default(),
  ): Group | undefined {
    return findGroupByPath(this, path, options);
  }

  public findEntryByPath(
    path: string,
    options: PathOptions = PathOptions.default(),
  ): Entry | undefined {
    return findEntryByPath(this, path, options);
  }

  public entriesByPathPrefix(
    path: string,
    options: PathOptions = PathOptions.default(),
  ): Entry[] {
    return entriesByPath(this, path, options);
  }

  public removeEntry(group: Group, id: KeePassUuid): boolean {
    const index = group.entries.findIndex((entry) => uuidEqual(entry.id, id));
    if (index < 0) {
      return false;
    }
    group.entries.splice(index, 1).forEach((entry) => entry.dispose());
    return true;
  }

  public removeGroup(parent: Group, id: KeePassUuid): boolean {
    const index = parent.groups.findIndex((group) => uuidEqual(group.id, id));
    if (index < 0) {
      return false;
    }
    parent.groups.splice(index, 1).forEach((group) => group.dispose());
    return true;
  }

  public clearHistory(entry: Entry): void {
    entry.clearHistory();
  }

  public mergeFrom(
    source: Database,
    strategy: MergeStrategy = MergeStrategy.KeepTarget,
  ): void {
    if (this.disposed || source.disposed) {
      throw invalidArgument("database is disposed");
    }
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

  public copy(): Database {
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

  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.root.dispose();
    this.binaryPool.dispose();
  }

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
    legacyBinaries: source.legacyBinaries.map((binary) => binary.slice()),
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
  return group.entries.length +
    group.groups.reduce((total, child) => total + countEntries(child), 0);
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
      target.entries[index].dispose();
      target.entries[index] = remapEntry(
        sourceEntry,
        pool,
        sourcePool,
        references,
      );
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
        target.groups[index].dispose();
        target.groups[index] = remapGroup(
          sourceGroup,
          pool,
          sourcePool,
          references,
        );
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
