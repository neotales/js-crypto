import {
  Database,
  Entry,
  exportXml,
  Field,
  Group,
  importXml,
  ProtectedValue,
} from "./mod.ts";
import { databaseToSemantic, semanticToDatabase } from "./xml/model_codec.ts";

const xml =
  `<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name><Group>
<UUID>AQAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Work</Name><Entry><UUID>AgAAAAAAAAAAAAAAAAAAAA==</UUID>
<String><Key>Title</Key><Value>Original</Value></String><String><Key>UserName</Key><Value>user</Value></String>
<String><Key>URL</Key><Value>https://old.test</Value></String><String><Key>Notes</Key><Value>old notes</Value></String>
<String><Key>Password</Key><Value ProtectInMemory="True">old-password</Value></String>
<OverrideURL>cmd://independent</OverrideURL><History><Entry><UUID>AwAAAAAAAAAAAAAAAAAAAA==</UUID>
<String><Key>Title</Key><Value>Historical</Value></String></Entry></History></Entry></Group></Group></Root></KeePassFile>`;

Deno.test("canonical Entry edits synchronize fields, paths, clones, and XML", async () => {
  const database = semanticToDatabase(await importXml(xml));
  const entry = database.findEntryByPath("Root/Work/Original")!;
  entry.setTitle("Edited");
  entry.setUsername("new-user");
  entry.setUrl("https://new.test");
  entry.setNotes("new notes");
  entry.setPassword(ProtectedValue.fromText("new-password"));
  if (
    database.findEntryByPath("Root/Work/Edited") !== entry ||
    database.findEntryByPath("Root/Work/Original") !== undefined
  ) {
    throw new Error("title edit did not immediately refresh path lookup");
  }
  if (
    !entry.field("Password")?.protectInMemory ||
    entry.overrideUrl !== "cmd://independent"
  ) {
    throw new Error("password protection or independent override URL changed");
  }
  const clone = database.copy();
  const cloneEntry = clone.findEntryByPath("Root/Work/Edited")!;
  if (cloneEntry.password.revealText() !== "new-password") {
    throw new Error("clone did not retain independently owned password");
  }
  database.removeEntry(database.findGroupByPath("Root/Work")!, entry.id);
  if (cloneEntry.password.revealText() !== "new-password") {
    throw new Error("removing original disposed cloned password");
  }
  const output = exportXml(databaseToSemantic(clone));
  const reopened = semanticToDatabase(await importXml(output));
  const roundTrip = reopened.findEntryByPath("Root/Work/Edited")!;
  if (
    roundTrip.username !== "new-user" ||
    roundTrip.url !== "https://new.test" ||
    roundTrip.notes !== "new notes" ||
    roundTrip.password.revealText() !== "new-password" ||
    roundTrip.history[0]?.title !== "Historical" ||
    roundTrip.overrideUrl !== "cmd://independent"
  ) {
    throw new Error("edited canonical values did not survive XML round-trip");
  }
  if (roundTrip.field("Password")?.protectInMemory !== true) {
    throw new Error("password protection flag did not survive XML round-trip");
  }
  clone.dispose();
  reopened.dispose();
});

Deno.test("setField synchronizes projections while retaining field protection", () => {
  const entry = new Entry("Initial");
  entry.setField(
    new Field("Title", ProtectedValue.fromText("Field title"), true, true),
  );
  if (entry.title !== "Field title") {
    throw new Error("setField did not synchronize title");
  }
  entry.title = "Direct edit";
  if (
    entry.field("Title")?.value.revealText() !== "Direct edit" ||
    entry.field("Title")?.protectedValue !== true ||
    entry.field("Title")?.protectInMemory !== true
  ) {
    throw new Error("projection setter failed to preserve field protection");
  }
  entry.dispose();
});

Deno.test("opaque field replacement and removal do not reveal or resurrect data", async () => {
  const entry = new Entry("Initial");
  const invalidUtf8 = ProtectedValue.fromBytes(new Uint8Array([0xff]));
  entry.setField(new Field("CustomBinary", invalidUtf8));
  entry.setField(
    new Field("Password", ProtectedValue.fromBytes(new Uint8Array([0xfe]))),
  );
  entry.setField(new Field("CustomBinary", entry.field("CustomBinary")!.value));
  if (entry.password.revealBytes()[0] !== 0xfe) {
    throw new Error("password field was not retained as opaque bytes");
  }
  entry.dispose();

  const database = semanticToDatabase(await importXml(xml));
  const modelEntry = database.findEntryByPath("Root/Work/Original")!;
  for (const key of ["Title", "UserName", "URL", "Notes", "Password"]) {
    if (!modelEntry.removeField(key)) {
      throw new Error(`missing synthetic ${key} field`);
    }
  }
  if (
    modelEntry.title !== "" || modelEntry.username !== "" ||
    modelEntry.url !== "" || modelEntry.notes !== "" ||
    modelEntry.password.revealText() !== ""
  ) {
    throw new Error("removed standard field retained a live projection");
  }
  const reopened = semanticToDatabase(
    await importXml(exportXml(databaseToSemantic(database))),
  );
  const reopenedEntry = reopened.findGroupByPath("Root/Work")!.entries[0];
  if (
    reopenedEntry.title !== "" || reopenedEntry.username !== "" ||
    reopenedEntry.url !== "" || reopenedEntry.notes !== "" ||
    reopenedEntry.password.revealText() !== ""
  ) {
    throw new Error(
      "serialization fallback resurrected a removed standard value",
    );
  }
  database.dispose();
  reopened.dispose();
});

Deno.test("direct model clone, history cleanup, disposal, and inspect reject cycles safely", () => {
  const cyclicEntry = new Entry("Cycle");
  cyclicEntry.history.push(cyclicEntry);
  let entryCloneFailed = false;
  try {
    cyclicEntry.clone();
  } catch {
    entryCloneFailed = true;
  }
  if (!entryCloneFailed) throw new Error("entry clone accepted cyclic history");
  cyclicEntry.clearHistory();
  const sharedHistory = new Entry("Shared history");
  cyclicEntry.history.push(sharedHistory, sharedHistory);
  let sharedCloneFailed = false;
  try {
    cyclicEntry.clone();
  } catch {
    sharedCloneFailed = true;
  }
  if (!sharedCloneFailed) {
    throw new Error("entry clone accepted shared history ownership");
  }
  cyclicEntry.clearHistory();
  cyclicEntry.history.push(cyclicEntry);
  cyclicEntry.dispose();

  const cyclicGroup = new Group("Cycle");
  cyclicGroup.groups.push(cyclicGroup);
  let groupCloneFailed = false;
  try {
    cyclicGroup.clone();
  } catch {
    groupCloneFailed = true;
  }
  if (!groupCloneFailed) {
    throw new Error("group clone accepted cyclic ownership");
  }
  cyclicGroup.dispose();

  const cyclicDatabase = new Database();
  cyclicDatabase.root.groups.push(cyclicDatabase.root);
  let inspectFailed = false;
  try {
    const customInspect = cyclicDatabase as unknown as Record<
      symbol,
      () => string
    >;
    customInspect[Symbol.for("nodejs.util.inspect.custom")]();
  } catch {
    inspectFailed = true;
  }
  if (!inspectFailed) {
    throw new Error("database inspection accepted a cyclic tree");
  }
  cyclicDatabase.dispose();

  const root = new Group("Root");
  let deep = root;
  for (let depth = 0; depth < 258; depth++) {
    const child = new Group(`child-${depth}`);
    deep.groups.push(child);
    deep = child;
  }
  let deepCloneFailed = false;
  try {
    root.clone();
  } catch {
    deepCloneFailed = true;
  }
  if (!deepCloneFailed) throw new Error("group clone accepted excessive depth");
  root.dispose();
});
