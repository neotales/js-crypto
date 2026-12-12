import {
  Database,
  Entry,
  Field,
  Group,
  ProtectedValue,
  saveDatabase,
} from "../../../npm/keepass/mod.js";

const outputDir = Deno.env.get("JS_OUTPUT_DIR");
if (!outputDir) throw new Error("JS_OUTPUT_DIR is required.");
const marker = "harmless-kdbx-marker-a84d";
const passwordHash = await crypto.subtle.digest(
  "SHA-256",
  new TextEncoder().encode(marker),
);
const compositeKey = new Uint8Array(
  await crypto.subtle.digest("SHA-256", passwordHash),
);
const profiles = [
  {
    name: "AES-CBC/AES-KDF",
    cipher: "aes-256-cbc",
    kdf: { kind: "aes-kdf", rounds: 8 },
  },
  {
    name: "AES-CBC/Argon2d",
    cipher: "aes-256-cbc",
    kdf: { kind: "argon2d", memoryKiB: 1024, iterations: 1, parallelism: 1 },
  },
  {
    name: "AES-CBC/Argon2id",
    cipher: "aes-256-cbc",
    kdf: { kind: "argon2id", memoryKiB: 1024, iterations: 1, parallelism: 1 },
  },
  {
    name: "ChaCha20/AES-KDF",
    cipher: "chacha20",
    kdf: { kind: "aes-kdf", rounds: 8 },
  },
  {
    name: "ChaCha20/Argon2d",
    cipher: "chacha20",
    kdf: { kind: "argon2d", memoryKiB: 1024, iterations: 1, parallelism: 1 },
  },
  {
    name: "ChaCha20/Argon2id",
    cipher: "chacha20",
    kdf: { kind: "argon2id", memoryKiB: 1024, iterations: 1, parallelism: 1 },
  },
] as const;

const frames: Uint8Array[] = [];
for (const profile of profiles) {
  const database = new Database();
  try {
    database.meta.name = "synthetic-kdbx-interop";
    const group = new Group("synthetic-nested-group");
    const entry = new Entry("synthetic-entry");
    entry.setField(
      new Field("Title", ProtectedValue.fromText("synthetic-entry")),
    );
    entry.setField(
      new Field("UserName", ProtectedValue.fromText("synthetic-user")),
    );
    entry.setField(
      new Field(
        "URL",
        ProtectedValue.fromText("https://synthetic.invalid/marker"),
      ),
    );
    entry.setField(
      new Field(
        "Notes",
        ProtectedValue.fromText("Synthetic-only integration fixture."),
      ),
    );
    entry.setField(
      new Field("Password", ProtectedValue.fromText(marker), true, true),
    );
    entry.setField(
      new Field("fixture-marker", ProtectedValue.fromText("field-marker-51c2")),
    );
    const reference = database.binaryPool.add(
      Uint8Array.of(0x11, 0x80, 0x22, 0x00, 0x33),
      false,
    );
    entry.attachments.push({ name: "dummy-marker.bin", reference });
    group.entries.push(entry);
    database.root.groups.push(group);
    frames.push(
      await saveDatabase(database, compositeKey, {
        version: 1,
        formatVersion: "4.1",
        cipher: profile.cipher,
        compression: "none",
        streamId: 2,
        kdf: profile.kdf,
      }),
    );
  } finally {
    database.dispose();
  }
}

const totalLength = frames.reduce((sum, frame) => sum + 5 + frame.length, 0);
if (totalLength > 6 * (1024 * 1024 + 5)) {
  throw new Error("Synthetic JS frames exceed the test bound.");
}
const framed = new Uint8Array(totalLength);
const view = new DataView(framed.buffer);
let offset = 0;
for (const [ordinal, frame] of frames.entries()) {
  if (frame.length === 0 || frame.length > 1024 * 1024) {
    throw new Error(`Synthetic profile ${ordinal} exceeds frame bound.`);
  }
  framed[offset++] = ordinal;
  view.setUint32(offset, frame.length, true);
  offset += 4;
  framed.set(frame, offset);
  offset += frame.length;
  frame.fill(0);
}
await Deno.writeFile(`${outputDir}/js-fixtures.bin`, framed);
framed.fill(0);
compositeKey.fill(0);
