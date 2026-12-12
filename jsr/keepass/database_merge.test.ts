import { Database, Entry, Group, KeePassUuid, MergeStrategy } from "./mod.ts";

function uuid(value: number): KeePassUuid {
  const bytes = new Uint8Array(16);
  bytes[0] = value;
  return new KeePassUuid(bytes);
}

Deno.test("merge preserves target-only descendants and target history", () => {
  const target = new Database();
  const source = new Database();
  const targetGroup = new Group("old", uuid(1));
  targetGroup.times.modified = 1;
  const existing = new Entry("target", uuid(2));
  existing.times.modified = 1;
  const targetHistory = new Entry("target history", uuid(3));
  targetHistory.attachments.push({
    name: "target-bytes",
    reference: target.binaryPool.add(new Uint8Array([1, 2]), false),
  });
  existing.history.push(targetHistory);
  targetGroup.entries.push(existing);
  targetGroup.groups.push(new Group("target-only", uuid(4)));
  target.root.groups.push(targetGroup);
  const sourceGroup = new Group("new", uuid(1));
  sourceGroup.times.modified = 2;
  const sourceEntry = new Entry("source", uuid(2));
  const sourceHistory = new Entry("source history", uuid(3));
  sourceHistory.attachments.push({
    name: "source-bytes",
    reference: source.binaryPool.add(new Uint8Array([3, 4]), false),
  });
  sourceEntry.history.push(sourceHistory);
  sourceGroup.entries.push(sourceEntry);
  source.root.groups.push(sourceGroup);
  target.mergeFrom(source, MergeStrategy.PreferSource);
  const merged = target.findEntry(uuid(2))!;
  if (
    targetGroup.name !== "new" || target.findGroup(uuid(4)) === undefined ||
    merged.title !== "source" || merged.history.length !== 2 ||
    merged.history[0].title !== "source history" ||
    merged.history[1].title !== "target history" ||
    merged.history[0].id.toBase64() !== uuid(3).toBase64() ||
    merged.history[1].id.toBase64() !== uuid(3).toBase64()
  ) {
    throw new Error(
      "merge lost the selected entry or distinct same-ID snapshots",
    );
  }
  const targetBytes = target.binaryPool.get(
    merged.history[1].attachments[0].reference,
  )!.revealBytes();
  const sourceBytes = target.binaryPool.get(
    merged.history[0].attachments[0].reference,
  )!.revealBytes();
  if (
    targetBytes[0] !== 1 || targetBytes[1] !== 2 || sourceBytes[0] !== 3 ||
    sourceBytes[1] !== 4
  ) {
    throw new Error(
      "merge did not preserve and remap history attachment bytes",
    );
  }
  targetBytes.fill(0);
  sourceBytes.fill(0);
  target.mergeFrom(source, MergeStrategy.PreferSource);
  if (target.findEntry(uuid(2))!.history.length !== 2) {
    throw new Error("repeating merge duplicated equivalent history snapshots");
  }
  target.dispose();
  source.dispose();
});

Deno.test("merge rejects invalid source history attachment without changing target", () => {
  const target = new Database();
  const source = new Database();
  const retained = new Entry("retained", uuid(5));
  target.root.entries.push(retained);
  const incoming = new Entry("incoming", uuid(5));
  incoming.times.modified = 2;
  const invalidHistory = new Entry("invalid history", uuid(6));
  invalidHistory.attachments.push({ name: "missing", reference: 7 });
  incoming.history.push(invalidHistory);
  source.root.entries.push(incoming);
  let failed = false;
  try {
    target.mergeFrom(source, MergeStrategy.PreferSource);
  } catch {
    failed = true;
  }
  if (
    !failed || target.findEntry(uuid(5)) !== retained ||
    retained.title !== "retained" || retained.password.revealText() !== ""
  ) {
    throw new Error("invalid source merge mutated or disposed target");
  }
});

Deno.test("history equality ignores object key insertion order", () => {
  const target = new Database();
  const source = new Database();
  const targetEntry = new Entry("current", uuid(7));
  const sourceEntry = new Entry("current", uuid(7));
  const left = new Entry("same snapshot", uuid(8));
  const right = new Entry("same snapshot", uuid(8));
  left.times = {
    created: 1,
    modified: 2,
    accessed: 3,
    expires: 4,
    expiresEnabled: false,
    usageCount: 5,
    locationChanged: 6,
  };
  right.times = {
    modified: 2,
    created: 1,
    accessed: 3,
    expires: 4,
    expiresEnabled: false,
    usageCount: 5,
    locationChanged: 6,
  };
  left.autoType = {
    enabled: true,
    obfuscated: false,
    defaultSequence: "{USERNAME}",
    associations: [{ window: "app", keystrokes: "{USERNAME}" }],
  };
  right.autoType = {
    associations: [{ keystrokes: "{USERNAME}", window: "app" }],
    defaultSequence: "{USERNAME}",
    obfuscated: false,
    enabled: true,
  };
  left.customData.items.push({ key: "k", value: "v", lastModification: 9 });
  right.customData.items.push({ value: "v", key: "k", lastModification: 9 });
  targetEntry.history.push(left);
  sourceEntry.history.push(right);
  target.root.entries.push(targetEntry);
  source.root.entries.push(sourceEntry);

  target.mergeFrom(source, MergeStrategy.PreferSource);
  if (target.findEntry(uuid(7))!.history.length !== 1) {
    throw new Error("equivalent snapshots differed only by object key order");
  }
  target.mergeFrom(source, MergeStrategy.PreferSource);
  if (target.findEntry(uuid(7))!.history.length !== 1) {
    throw new Error("repeat merge duplicated equivalent snapshots");
  }
  target.dispose();
  source.dispose();
});

Deno.test("public model operations reject cyclic trees and dispose safely", () => {
  const database = new Database();
  database.root.groups.push(database.root);
  let failed = false;
  try {
    database.copy();
  } catch {
    failed = true;
  }
  if (!failed) throw new Error("copy accepted cyclic model");
  database.dispose();
  if (!database.isDisposed) throw new Error("dispose did not complete");
});
