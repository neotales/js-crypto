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
import { readLegacyDatabase } from "./legacy.ts";
import { KeePassError } from "../errors.ts";
import { FramingError, extractOuterHeaderFields } from "../framing/mod.ts";
import { VariantDictionary } from "../variant_dictionary.ts";
import { importXml } from "../xml.ts";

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

test("high-level KDBX4 round trips supported version, cipher, compression, and protected stream settings", async () => {
  for (const formatVersion of ["4.0", "4.1"] as const) {
    for (const cipher of ["aes-256-cbc", "chacha20"] as const) {
      for (const compression of ["none", "gzip"] as const) {
        for (const streamId of [2, 3] as const) {
          const settings: Kdbx4Profile = {
            ...profile,
            formatVersion,
            cipher,
            compression,
            streamId,
          };
          const source = new Database();
          source.root.entries.push(new Entry("profile-marker"));
          const bytes = await saveDatabase(source, key, settings);
          const opened = await openDatabase(bytes, key);
          assert.deepEqual(opened.settings, settings);
          assert.equal(opened.database.root.entries[0].title, "profile-marker");
          opened.database.dispose();
          source.dispose();
        }
      }
    }
  }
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

test("legacy read retains explicit opt-in and caller-owned input on early failure", async () => {
  const bytes = Uint8Array.of(1, 2, 3);
  const originalBytes = bytes.slice();
  const callerKey = key.slice();
  await assert.rejects(
    readLegacyDatabase(bytes, callerKey, {} as never),
    { kind: "unsupported" },
  );
  assert.deepEqual(bytes, originalBytes);
  assert.deepEqual(callerKey, key);
});

test("openDatabase maps expected framing failures to KeePassError with causes and preserves input", async () => {
  const input = new Uint8Array(21);
  input[12] = 0;
  new DataView(input.buffer).setInt32(13, 4, true);
  const original = input.slice();
  const compositeKey = key.slice();
  await assert.rejects(openDatabase(new Uint8Array(0), compositeKey), (error) => {
    assert.ok(error instanceof KeePassError);
    assert.equal(error.kind, "truncated");
    assert.ok(error.cause instanceof FramingError);
    return true;
  });
  await assert.rejects(openDatabase(input, compositeKey), (error) => {
    assert.ok(error instanceof KeePassError);
    assert.equal(error.kind, "malformed");
    assert.ok(error.cause instanceof FramingError);
    return true;
  });
  const source = new Database();
  const valid = await saveDatabase(source, compositeKey, profile);
  source.dispose();
  const tampered = valid.slice();
  tampered[tampered.length - 37] ^= 1;
  const tamperedBefore = tampered.slice();
  await assert.rejects(openDatabase(tampered, compositeKey), (error) => {
    assert.ok(error instanceof KeePassError);
    assert.equal(error.kind, "authentication");
    assert.ok(error.cause instanceof FramingError);
    assert.equal(error.cause.code, "AUTHENTICATION");
    return true;
  });
  assert.deepEqual(tampered, tamperedBefore);
  assert.deepEqual(input, original);
  assert.deepEqual(compositeKey, key);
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

test("openDatabase propagates cancellation into XML parsing", async () => {
  const source = new Database();
  source.root.entries.push(new Entry("synthetic-title"));
  const bytes = await saveDatabase(source, key, profile);
  source.dispose();
  await assert.rejects(
    openDatabase(bytes, key, { signal: abortOnCheck(4) }),
    { kind: "cancelled" },
  );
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

test("saveDatabase(db, key) with no profile defaults to AES-KDF at >= 600,000 rounds, never 1", async () => {
  const database = new Database();
  database.root.entries.push(new Entry("default-kdf-marker"));
  // Two-argument form: the recommended default must be strong. Read the KDF
  // dictionary straight from the header so the test does not pay for a
  // second 600,000-round derivation on open.
  const bytes = await saveDatabase(database, key);
  const extracted = extractOuterHeaderFields(bytes);
  const entries = VariantDictionary.read(extracted.kdfDictionary).items;
  const roundsEntry = entries.find((item) => item.key === "R");
  assert.ok(roundsEntry, "default save header must carry AES-KDF rounds");
  assert.ok(roundsEntry.value.type === 0x05, "AES-KDF rounds must be a UInt64");
  const rounds = Number(roundsEntry.value.value);
  assert.ok(rounds >= 600_000, `default saveDatabase rounds must be >= 600000, got ${rounds}`);
  database.dispose();
});

test("openDatabase enforces maxEntries and Argon2 limits from resolved limits", async () => {
  const source = new Database();
  source.root.entries.push(new Entry("one"));
  source.root.entries.push(new Entry("two"));
  const bytes = await saveDatabase(source, key, profile);
  source.dispose();
  await assert.rejects(
    openDatabase(bytes, key, { limits: { maxEntries: 1 } }),
    { kind: "resource_limit" },
  );
  const ok = await openDatabase(bytes, key, { limits: { maxEntries: 2 } });
  assert.equal(ok.database.root.entries.length, 2);
  ok.database.dispose();

  // Argon2 file sealed with explicit fast-but-real parameters; a lowered
  // total-work ceiling must reject it in openDatabase before the KDF.
  const argonProfile: Kdbx4Profile = {
    ...profile,
    kdf: { kind: "argon2id", memoryKiB: 1024, iterations: 3, parallelism: 1 },
  };
  const argonSource = new Database();
  const argonBytes = await saveDatabase(argonSource, key, argonProfile);
  argonSource.dispose();
  await assert.rejects(
    openDatabase(argonBytes, key, { limits: { maxArgon2WorkKibPasses: 1024 } }),
    { kind: "resource_limit" },
  );
});

test("importXml aborts during parsing when entry count exceeds maxEntries", async () => {
  const uuid = (n: number) =>
    Buffer.from(Uint8Array.from({ length: 16 }, (_, i) => (i === 0 ? n : 0))).toString("base64");
  const entry = (n: number) =>
    `<Entry><UUID>${uuid(n)}</UUID><String><Key>Title</Key><Value>t${n}</Value></String></Entry>`;
  const xml = `<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta><DatabaseName>S</DatabaseName></Meta><Root><Group><UUID>${uuid(0)}</UUID><Name>R</Name>${entry(1)}${entry(2)}${entry(3)}</Group></Root></KeePassFile>`;
  const semantic = await importXml(xml, { limits: { maxEntries: 3 } });
  assert.equal(semantic.root.entries.length, 3);
  await assert.rejects(importXml(xml, { limits: { maxEntries: 2 } }), { kind: "resource_limit" });
});
