import assert from "node:assert/strict";
import { openDatabase } from "../../../npm/keepass/mod.js";

const marker = "harmless-kdbx-marker-a84d";
const passwordHash = await crypto.subtle.digest(
  "SHA-256",
  new TextEncoder().encode(marker),
);
const compositeKey = new Uint8Array(
  await crypto.subtle.digest("SHA-256", passwordHash),
);
const fixtureDir = Deno.env.get("KEEPASS_FIXTURE_DIR");
if (!fixtureDir) throw new Error("KEEPASS_FIXTURE_DIR is required.");
const profiles = [
  { cipher: "aes-256-cbc", kdf: "aes-kdf" },
  { cipher: "aes-256-cbc", kdf: "argon2d" },
  { cipher: "aes-256-cbc", kdf: "argon2id" },
  { cipher: "chacha20", kdf: "aes-kdf" },
  { cipher: "chacha20", kdf: "argon2d" },
  { cipher: "chacha20", kdf: "argon2id" },
] as const;

for (const [ordinal, profile] of profiles.entries()) {
  Deno.test(`.NET→JS ${ordinal}: ${profile.cipher}/${profile.kdf}`, async () => {
    const bytes = await Deno.readFile(`${fixtureDir}/${ordinal}.kdbx`);
    const { database, settings } = await openDatabase(bytes, compositeKey, {
      maxBytes: 1024 * 1024,
      maxKdfRounds: 10_000,
    });
    try {
      assert.equal(settings.formatVersion, "4.1");
      assert.equal(settings.cipher, profile.cipher);
      assert.equal(settings.compression, "none");
      assert.equal(settings.kdf.kind, profile.kdf);
      if (profile.kdf === "aes-kdf") assert.equal(settings.kdf.rounds, 8);
      else {
        assert.equal(settings.kdf.memoryKiB, 8192);
        assert.equal(settings.kdf.iterations, 1);
        assert.equal(settings.kdf.parallelism, 1);
      }
      assert.equal(database.meta.name, "synthetic-kdbx-interop");
      assert.equal(database.root.groups[0].name, "synthetic-nested-group");
      const entry = database.root.groups[0].entries[0];
      assert.equal(entry.title, "synthetic-entry");
      assert.equal(entry.username, "synthetic-user");
      assert.equal(entry.field("Password")?.value.revealText(), marker);
      assert.equal(
        entry.field("fixture-marker")?.value.revealText(),
        "field-marker-51c2",
      );
      assert.equal(entry.url, "https://synthetic.invalid/marker");
      assert.equal(entry.notes, "Synthetic-only integration fixture.");
      assert.equal(entry.attachments.length, 1);
      assert.equal(entry.attachments[0].name, "dummy-marker.bin");
      assert.deepEqual(
        database.binaryPool.get(entry.attachments[0].reference)?.revealBytes(),
        Uint8Array.of(0x11, 0x80, 0x22, 0x00, 0x33),
      );
    } finally {
      database.dispose();
    }
  });
}
