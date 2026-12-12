import { test } from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { Database } from "../database.ts";
import { Entry, Field } from "../metadata.ts";
import { KeePassUuid } from "../primitives.ts";
import { ProtectedValue } from "../secrets.ts";
import {
  openDatabase,
  saveDatabase,
  type Kdbx4Profile,
} from "./kdbx4.ts";

const profile: Kdbx4Profile = {
  version: 1,
  formatVersion: "4.1",
  kdf: { kind: "aes-kdf", rounds: 1 },
  cipher: "aes-256-cbc",
  compression: "none",
  streamId: 2,
};
const key = new Uint8Array(32).fill(7);
function abortOnCheck(checkNumber: number): AbortSignal {
  let checks = 0;
  return Object.defineProperty({}, "aborted", {
    get() {
      checks++;
      return checks >= checkNumber;
    },
  }) as AbortSignal;
}

test("openDatabase and saveDatabase preserve edited title, history, and attachments with fresh randomness", async () => {
  const source = new Database();
  source.meta.protectTitle = false;
  const entry = new Entry("synthetic-title", new KeePassUuid(new Uint8Array(16).fill(4)));
  entry.history.push(entry.clone());
  entry.attachments.push({ name: "synthetic.bin", reference: source.binaryPool.add(Uint8Array.of(1, 2, 3), false) });
  source.root.entries.push(entry);
  const first = await saveDatabase(source, key, profile);
  const opened = await openDatabase(first, key);
  const loaded = opened.database;
  assert.deepEqual(opened.settings, profile);
  assert.equal(loaded.root.entries[0].title, "synthetic-title");
  const loadedEntry = loaded.root.entries[0];
  const titleField = loadedEntry.field("Title")!;
  loadedEntry.setField(new Field(
    "Title",
    ProtectedValue.fromText("edited-synthetic-entry"),
    titleField.protectedValue,
    titleField.protectInMemory,
  ));
  loadedEntry.title = "edited-synthetic-entry";
  assert.equal(loaded.root.entries[0].title, "edited-synthetic-entry");
  const second = await saveDatabase(loaded, key, opened.settings);
  assert.notDeepEqual(first, second);
  const result = (await openDatabase(second, key)).database;
  assert.equal(result.root.entries[0].title, "edited-synthetic-entry");
  assert.equal(result.root.entries[0].history.length, 1);
  assert.equal(result.root.entries[0].history[0].title, "synthetic-title");
  assert.equal(result.root.entries[0].attachments.length, 1);
  const attachment = result.binaryPool.get(result.root.entries[0].attachments[0].reference)!;
  assert.deepEqual(attachment.revealBytes(), Uint8Array.of(1, 2, 3));
  source.dispose();
  loaded.dispose();
  result.dispose();
});

test("saveDatabase rejects models marked as not losslessly serializable", async () => {
  const database = new Database();
  database.canSaveLosslessly = false;
  await assert.rejects(saveDatabase(database, key, profile));
  database.dispose();
});

test("openDatabase honors an already-aborted signal", async () => {
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(openDatabase(new Uint8Array(), key, { signal: controller.signal }), { kind: "cancelled" });
});

test("openDatabase reports cooperative cancellation after authenticated open", async () => {
  const source = new Database();
  const bytes = await saveDatabase(source, key, profile);
  source.dispose();
  await assert.rejects(
    openDatabase(bytes, key, { signal: abortOnCheck(2) }),
    { kind: "cancelled" },
  );
});

test("saveDatabase checks cancellation after sealing and discards output", async () => {
  const database = new Database();
  await assert.rejects(
    saveDatabase(database, key, profile, { signal: abortOnCheck(3) }),
    { kind: "cancelled" },
  );
  database.dispose();
});

test("saveDatabase copies Buffer subarray keys and leaves caller memory unchanged", async () => {
  const backing = Buffer.alloc(34, 0x37);
  const key = backing.subarray(1, 33);
  const before = Uint8Array.from(key);
  const database = new Database();
  await saveDatabase(database, key, profile);
  assert.deepEqual(Uint8Array.from(key), before);
  const pending = saveDatabase(database, key, profile);
  backing.fill(0);
  const saved = await pending;
  const opened = await openDatabase(saved, before);
  opened.database.dispose();
  database.dispose();
});

test("saveDatabase rejects malformed settings before retaining key data", async () => {
  const backing = Buffer.alloc(34, 0x48);
  const key = backing.subarray(1, 33);
  const before = Uint8Array.from(key);
  const database = new Database();
  await assert.rejects(
    saveDatabase(database, key, null as unknown as Kdbx4Profile),
    { kind: "invalid_argument" },
  );
  assert.deepEqual(Uint8Array.from(key), before);
  database.dispose();
});
