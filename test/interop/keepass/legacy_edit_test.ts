import {
  readLegacyDatabase,
  writeLegacyDatabase,
  Entry,
  Field,
  ProtectedValue,
} from "../../../jsr/keepass/mod.ts";

const encoder = new TextEncoder();

Deno.test("edits the in-tree Rust legacy fixture and preserves fields and attachment", async () => {
  const process = new Deno.Command("rustup", {
    args: [
      "run", "1.100.0", "cargo", "run", "--quiet", "--locked", "--offline",
      "--manifest-path", "test/interop/keepass/Cargo.toml",
      "--bin", "kdbx_pipe", "--", "--edit-legacy",
    ],
    stdin: "piped",
    stdout: "piped",
    stderr: "null",
  }).spawn();
  const reader = process.stdout.getReader();
  const input = process.stdin.getWriter();
  let key: Uint8Array | undefined;
  let fixture: Uint8Array | undefined;
  let rewritten: Uint8Array | undefined;
  let database: import("../../../jsr/keepass/mod.ts").Database | undefined;
  const read = bufferedReader(reader);
  try {
    if ((await read(1))[0] !== 6) throw new Error("Expected the legacy fixture.");
    const length = readU32(await read(4));
    if (length === 0 || length > 1024 * 1024) throw new Error("Fixture exceeds bound.");
    fixture = await read(length);
    key = await syntheticCompositeKey();
    const opened = await readLegacyDatabase(fixture, key, { allowLegacyKdbx3: true });
    database = opened.database;
    const settings = opened.settings;
    const entry = database.root.groups[0]?.entries[0];
    if (
      database.meta.name !== "synthetic-kdbx-interop" ||
      entry?.title !== "synthetic-entry" ||
      entry.username !== "synthetic-user" ||
      entry.url !== "https://synthetic.invalid/marker" ||
      entry.password.revealText() !== "harmless-kdbx-marker-a84d" ||
      entry.field("fixture-marker")?.value.revealText() !== "field-marker-51c2" ||
      entry.attachments.length !== 1 ||
      database.binaryPool.get(entry.attachments[0].reference)?.revealBytes().join(",") !==
        "17,128,34,0,51"
    ) throw new Error("Rust fixture semantics did not survive import.");

    const title = entry.field("Title");
    if (!title) throw new Error("Synthetic title field missing.");
    entry.setField(new Field(
      "Title",
      ProtectedValue.fromText("edited-synthetic-entry"),
      title.protectedValue,
      title.protectInMemory,
    ));
    entry.title = "edited-synthetic-entry";
    rewritten = await writeLegacyDatabase(database, key, {
      allowLegacyKdbx3: true,
      settings,
    });
    const prefix = new Uint8Array(4);
    new DataView(prefix.buffer).setUint32(0, rewritten.length, true);
    await input.write(prefix);
    await input.write(rewritten);
    if ((await read(1))[0] !== 0xff) throw new Error("Rust peer did not finish.");
    await input.close();
    if (!(await process.status).success) throw new Error("Rust rejected edited KDBX3.1.");
  } finally {
    try { await input.close(); } catch { /* The Rust peer may have exited on failure. */ }
    database?.dispose();
    key?.fill(0);
    fixture?.fill(0);
    rewritten?.fill(0);
    reader.releaseLock();
    input.releaseLock();
  }
});

async function syntheticCompositeKey(): Promise<Uint8Array> {
  const passwordComponent = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode("harmless-kdbx-marker-a84d")),
  );
  const composite = new Uint8Array(
    await crypto.subtle.digest("SHA-256", passwordComponent),
  );
  passwordComponent.fill(0);
  return composite;
}

function bufferedReader(
  reader: ReadableStreamDefaultReader<Uint8Array>,
): (length: number) => Promise<Uint8Array> {
  let buffered = new Uint8Array(0);
  return async (length) => {
    while (buffered.length < length) {
      const chunk = await reader.read();
      if (chunk.done) throw new Error("Rust peer closed protocol early.");
      const combined = new Uint8Array(buffered.length + chunk.value.length);
      combined.set(buffered);
      combined.set(chunk.value, buffered.length);
      buffered = combined;
    }
    const result = buffered.slice(0, length);
    buffered = buffered.slice(length);
    return result;
  };
}

function readU32(bytes: Uint8Array): number {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, true);
}
