import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { webcrypto } from "node:crypto";

const MAX_FRAME_BYTES = 1024 * 1024;
const FIXTURE_MARKER = "harmless-kdbx-marker-a84d";
const EDITED_TITLE = "edited-synthetic-entry";
const PEER_MANIFEST = fileURLToPath(new URL("./Cargo.toml", import.meta.url));
const CASES = [
  { cipher: "aes-256-cbc", kdf: { kind: "aes-kdf", rounds: 8 } },
  { cipher: "aes-256-cbc", kdf: { kind: "argon2d", memoryKiB: 32, iterations: 1, parallelism: 1 } },
  { cipher: "aes-256-cbc", kdf: { kind: "argon2id", memoryKiB: 32, iterations: 1, parallelism: 1 } },
  { cipher: "chacha20", kdf: { kind: "aes-kdf", rounds: 8 } },
  { cipher: "chacha20", kdf: { kind: "argon2d", memoryKiB: 32, iterations: 1, parallelism: 1 } },
  { cipher: "chacha20", kdf: { kind: "argon2id", memoryKiB: 32, iterations: 1, parallelism: 1 } },
];

if (process.argv.length !== 2) {
  throw new Error("npm-edit.mjs takes no arguments");
}

const checkoutRoot = process.cwd();
const packageManifest = JSON.parse(
  await readFile(resolve(checkoutRoot, "package.json"), "utf8"),
);
if (packageManifest.name !== "@neotales/js-crypto") {
  throw new Error("run npm-edit.mjs from the assembled js-crypto package root");
}

// Resolve only the generated public package at its fixed workspace location.
const publicKeepassUrl = pathToFileURL(
  resolve(checkoutRoot, "npm/keepass/mod.js"),
);
const {
  openDatabase,
  saveDatabase,
  readLegacyDatabase,
  writeLegacyDatabase,
} = await import(publicKeepassUrl.href);

assert.equal(typeof openDatabase, "function");
assert.equal(typeof saveDatabase, "function");
assert.equal(typeof readLegacyDatabase, "function");
assert.equal(typeof writeLegacyDatabase, "function");

async function deriveFixtureComposite() {
  const passwordBytes = new TextEncoder().encode(FIXTURE_MARKER);
  let passwordComponent;
  try {
    passwordComponent = new Uint8Array(
      await webcrypto.subtle.digest("SHA-256", passwordBytes),
    );
    return new Uint8Array(
      await webcrypto.subtle.digest("SHA-256", passwordComponent),
    );
  } finally {
    passwordBytes.fill(0);
    passwordComponent?.fill(0);
  }
}

function createFrameReader(stream) {
  const iterator = stream[Symbol.asyncIterator]();
  let buffered = Buffer.alloc(0);
  return async (size) => {
    while (buffered.length < size) {
      const next = await iterator.next();
      if (next.done) throw new Error("Rust peer closed a frame early");
      buffered = Buffer.concat([buffered, next.value]);
    }
    const value = buffered.subarray(0, size);
    buffered = buffered.subarray(size);
    return value;
  };
}

async function writeBytes(stream, bytes) {
  if (stream.write(bytes)) return;
  await new Promise((resolvePromise, reject) => {
    stream.once("drain", resolvePromise);
    stream.once("error", () => reject(new Error("Rust peer input pipe failed")));
  });
}

async function sendFrame(stream, bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0 ||
    bytes.length > MAX_FRAME_BYTES) {
    throw new Error("JS output exceeded the fixed KDBX frame bound");
  }
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32LE(bytes.length);
  await writeBytes(stream, prefix);
  await writeBytes(stream, bytes);
}

async function readKdbxFrame(read) {
  const length = (await read(4)).readUInt32LE(0);
  if (length === 0 || length > MAX_FRAME_BYTES) {
    throw new Error("Rust KDBX frame exceeded the fixed bound");
  }
  return new Uint8Array(await read(length));
}

function assertCommonModel(database, expectedTitle = "synthetic-entry") {
  assert.equal(database.canSaveLosslessly, true);
  assert.equal(database.meta.name, "synthetic-kdbx-interop");
  assert.equal(database.meta.historyMaxItems, -1);
  assert.equal(database.root.groups.length, 1);
  const group = database.root.groups[0];
  assert.equal(group.name, "synthetic-nested-group");
  assert.equal(group.entries.length, 1);
  const entry = group.entries[0];
  assert.equal(entry.title, expectedTitle);
  assert.equal(entry.username, "synthetic-user");
  assert.equal(entry.url, "https://synthetic.invalid/marker");
  assert.equal(entry.notes, "Synthetic-only integration fixture.");
  assert.equal(entry.attachments.length, 1);
  assert.equal(entry.attachments[0].name, "dummy-marker.bin");
  const attachment = database.binaryPool.records[entry.attachments[0].reference];
  assert.ok(attachment);
  const bytes = attachment.revealBytes();
  try {
    assert.deepEqual([...bytes], [0x11, 0x80, 0x22, 0x00, 0x33]);
  } finally {
    bytes.fill(0);
  }
  assert.equal(entry.field("fixture-marker")?.value.revealText(), "field-marker-51c2");
}

function assertKdbx4Settings(settings, profile) {
  assert.deepEqual(settings, {
    version: 1,
    formatVersion: "4.1",
    cipher: profile.cipher,
    compression: "none",
    streamId: 2,
    kdf: profile.kdf,
  });
}

function assertLegacySettings(settings) {
  assert.deepEqual(settings, {
    version: "3.1",
    cipher: "aes-256-cbc",
    compression: 0,
    transformRounds: 8,
    blockBytes: 1024,
    innerStreamId: 2,
  });
}

async function editFrame(caseId, original, compositeKey) {
  let database;
  let output;
  let openedSettings;
  try {
    if (caseId === 6) {
      const opened = await readLegacyDatabase(original, compositeKey, {
        allowLegacyKdbx3: true,
      });
      database = opened.database;
      assertLegacySettings(opened.settings);
      openedSettings = opened.settings;
    } else {
      const opened = await openDatabase(original, compositeKey);
      database = opened.database;
      assertKdbx4Settings(opened.settings, CASES[caseId]);
      openedSettings = opened.settings;
    }
    const originalSettings = structuredClone(openedSettings);

    assertCommonModel(database);
    const entry = database.root.groups[0].entries[0];
    entry.title = EDITED_TITLE;
    assert.equal(entry.title, EDITED_TITLE);
    assert.equal(entry.username, "synthetic-user");
    assert.equal(entry.url, "https://synthetic.invalid/marker");
    assert.equal(entry.notes, "Synthetic-only integration fixture.");
    assert.equal(database.canSaveLosslessly, true);

    output = caseId === 6
      ? await writeLegacyDatabase(database, compositeKey, {
        allowLegacyKdbx3: true,
        settings: openedSettings,
      })
      : await saveDatabase(database, compositeKey, openedSettings);
    assert.deepEqual(openedSettings, originalSettings);
    if (!(output instanceof Uint8Array) || output.length === 0 ||
      output.length > MAX_FRAME_BYTES) {
      throw new Error("public writer returned an invalid bounded KDBX document");
    }

    let reopenedDatabase;
    try {
      if (caseId === 6) {
        const reopened = await readLegacyDatabase(output, compositeKey, {
          allowLegacyKdbx3: true,
        });
        reopenedDatabase = reopened.database;
        assert.deepEqual(reopened.settings, originalSettings);
      } else {
        const reopened = await openDatabase(output, compositeKey);
        reopenedDatabase = reopened.database;
        assert.deepEqual(reopened.settings, originalSettings);
      }
      assertCommonModel(reopenedDatabase, EDITED_TITLE);
    } finally {
      reopenedDatabase?.dispose();
    }
    return output;
  } finally {
    database?.dispose();
  }
}

async function main() {
  const child = spawn(
    "rustup",
    [
      "run",
      "1.100.0",
      "cargo",
      "run",
      "--quiet",
      "--locked",
      "--offline",
      "--manifest-path",
      PEER_MANIFEST,
      "--bin",
      "kdbx_pipe",
      "--",
      "--edit-all",
    ],
    { stdio: ["pipe", "pipe", "ignore"] },
  );
  const read = createFrameReader(child.stdout);
  const completion = new Promise((resolvePromise, reject) => {
    child.once("error", () => reject(new Error("Rust peer could not start")));
    child.once("close", (code, signal) => resolvePromise([code, signal]));
  });
  let compositeKey;
  let completed = false;
  try {
    compositeKey = await deriveFixtureComposite();
    for (let expectedCase = 0; expectedCase < 7; expectedCase++) {
      const ordinal = (await read(1))[0];
      assert.equal(ordinal, expectedCase);
      const original = await readKdbxFrame(read);
      let output;
      try {
        output = await editFrame(ordinal, original, compositeKey);
        await sendFrame(child.stdin, output);
      } finally {
        original.fill(0);
        output?.fill(0);
      }
    }
    assert.equal((await read(1))[0], 0xff);
    child.stdin.end();
    const [status, signal] = await completion;
    assert.equal(signal, null);
    assert.equal(status, 0);
    completed = true;
    process.stdout.write("npm public API edited all seven synthetic KDBX fixtures\n");
  } finally {
    compositeKey?.fill(0);
    if (!completed) {
      child.stdin.destroy();
      child.kill();
      await completion.catch(() => {});
    }
  }
}

await main();
