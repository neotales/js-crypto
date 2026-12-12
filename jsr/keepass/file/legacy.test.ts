import { test } from "node:test";
import assert from "node:assert/strict";
import {
  Database,
  DEFAULT_LEGACY_DOCUMENT_LIMITS,
  Entry,
  readLegacyDatabase,
  writeLegacyDatabase,
} from "../mod.ts";

const compositeKey = new Uint8Array(32).fill(0x36);

test("legacy defaults are immutable and round, setting overrides take precedence", async () => {
  assert.ok(Object.isFrozen(DEFAULT_LEGACY_DOCUMENT_LIMITS));
  assert.equal(DEFAULT_LEGACY_DOCUMENT_LIMITS.maxAesKdfRounds, 1_000_000);
  assert.equal(DEFAULT_LEGACY_DOCUMENT_LIMITS.maxInputBytes, 64 * 1024 * 1024);

  const source = new Database();
  source.root.entries.push(new Entry("legacy synthetic"));
  const first = await writeLegacyDatabase(source, compositeKey, {
    allowLegacyKdbx3: true,
    transformRounds: 3,
    compression: 0,
    innerStreamId: 2,
    blockBytes: 64,
  });
  source.dispose();

  const opened = await readLegacyDatabase(first, compositeKey, {
    allowLegacyKdbx3: true,
    limits: { maxAesKdfRounds: 3 },
  });
  const rewritten = await writeLegacyDatabase(opened.database, compositeKey, {
    allowLegacyKdbx3: true,
    settings: opened.settings,
    transformRounds: 5,
    compression: 1,
    innerStreamId: 3,
    blockBytes: 128,
  });
  opened.database.dispose();
  const result = await readLegacyDatabase(rewritten, compositeKey, {
    allowLegacyKdbx3: true,
  });
  assert.equal(result.settings.transformRounds, 5);
  assert.equal(result.settings.compression, 1);
  assert.equal(result.settings.innerStreamId, 3);
  assert.equal(result.settings.blockBytes, 128);
  assert.equal(result.database.root.entries[0].title, "legacy synthetic");
  result.database.dispose();

  const limited = new Database();
  await assert.rejects(
    writeLegacyDatabase(limited, compositeKey, {
      allowLegacyKdbx3: true,
      transformRounds: 5,
      limits: { maxAesKdfRounds: 4 },
    }),
    { kind: "resource_limit" },
  );
  limited.dispose();
});
