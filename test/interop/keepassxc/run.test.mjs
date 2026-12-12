import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { sha256Sync } from "../../../npm/crypto/mod.js";
import {
  Database,
  Entry,
  Field,
  Group,
  ProtectedValue,
  readKdbx4Header,
  readLegacyDatabase,
  saveDatabase,
  writeLegacyDatabase,
} from "../../../npm/keepass/mod.js";

const passwordText = "synthetic-keepassxc-test-only";
const groupMarker = "synthetic-group-marker";
const titleMarker = "synthetic-title-marker";

async function withScratch(callback) {
  const scratch = await mkdtemp(join(tmpdir(), "keepassxc-interop-"));
  if (process.platform !== "win32") await chmod(scratch, 0o700);
  try {
    await Promise.all(
      ["config", "data", "cache"].map((name) =>
        mkdir(join(scratch, name), { mode: 0o700 })
      ),
    );
    await callback(scratch);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}

function runCli(scratch, args, input = "") {
  return new Promise((resolve, reject) => {
    const child = spawn("keepassxc-cli", args, {
      cwd: scratch,
      env: {
        PATH: process.env.PATH,
        HOME: scratch,
        XDG_CONFIG_HOME: join(scratch, "config"),
        XDG_DATA_HOME: join(scratch, "data"),
        XDG_CACHE_HOME: join(scratch, "cache"),
        QT_QPA_PLATFORM: "offscreen",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const stdout = [];
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.once(
      "error",
      () => reject(new Error("could not start keepassxc-cli")),
    );
    child.once("close", (code, signal) => {
      if (signal !== null || code !== 0) {
        reject(
          new Error(`keepassxc-cli ${args[0]} failed (${code ?? signal})`),
        );
      } else resolve(Buffer.concat(stdout).toString("utf8"));
    });
    child.stdin.end(input);
  });
}

function passwordComponent() {
  const bytes = new TextEncoder().encode(passwordText);
  try {
    const component = sha256Sync(bytes);
    try {
      return sha256Sync(component);
    } finally {
      component.fill(0);
    }
  } finally {
    bytes.fill(0);
  }
}

test("KeePassXC reads and lists a JS-created synthetic KDBX4", async () => {
  await withScratch(async (scratch) => {
    const path = join(scratch, "js-created.kdbx");
    const database = new Database();
    const group = new Group(groupMarker);
    const entry = new Entry(titleMarker);
    entry.setField(new Field("Title", ProtectedValue.fromText(titleMarker)));
    group.entries.push(entry);
    database.root.groups.push(group);
    const settings = {
      version: 1,
      formatVersion: "4.1",
      cipher: "aes-256-cbc",
      compression: "gzip",
      streamId: 2,
      kdf: { kind: "aes-kdf", rounds: 1_000_000 },
    };
    const key = passwordComponent();
    try {
      const bytes = await saveDatabase(database, key, settings);
      assert.equal(readKdbx4Header(bytes).version, "4.1");
      await writeFile(path, bytes);
    } finally {
      key.fill(0);
      database.dispose();
    }
    const listing = await runCli(
      scratch,
      ["ls", "-q", "-R", path],
      `${passwordText}\n`,
    );
    assert.ok(listing.includes(groupMarker));
    assert.ok(listing.includes(titleMarker));
  });
});

test("JS edits a KeePassXC-created empty synthetic group database", async () => {
  await withScratch(async (scratch) => {
    const path = join(scratch, "xc-created.kdbx");
    await runCli(
      scratch,
      ["db-create", "-q", "-p", path],
      `${passwordText}\n${passwordText}\n`,
    );
    await runCli(
      scratch,
      ["mkdir", "-q", path, groupMarker],
      `${passwordText}\n`,
    );
    const bytes = new Uint8Array(await readFile(path));
    assert.equal(
      new DataView(bytes.buffer, bytes.byteOffset, 12).getUint32(8, true),
      0x0003_0001,
    );
    const key = passwordComponent();
    let opened;
    try {
      opened = await readLegacyDatabase(bytes, key, {
        allowLegacyKdbx3: true,
      });
      assert.equal(opened.database.root.groups[0]?.name, groupMarker);
      assert.equal(opened.database.root.groups[0]?.entries.length, 0);
      const entry = new Entry(titleMarker);
      entry.setField(new Field("Title", ProtectedValue.fromText(titleMarker)));
      opened.database.root.groups[0].entries.push(entry);
      const edited = await writeLegacyDatabase(opened.database, key, {
        allowLegacyKdbx3: true,
        settings: opened.settings,
      });
      await writeFile(path, edited);
    } finally {
      key.fill(0);
      opened?.database.dispose();
      bytes.fill(0);
    }
    const listing = await runCli(
      scratch,
      ["ls", "-q", "-R", path],
      `${passwordText}\n`,
    );
    assert.ok(listing.includes(groupMarker));
    assert.ok(listing.includes(titleMarker));
  });
});
