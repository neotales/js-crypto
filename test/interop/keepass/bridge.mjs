import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve } from "node:path";

const MAX_XML_BYTES = 64 * 1024;
const peerManifest = fileURLToPath(new URL("./Cargo.toml", import.meta.url));
const selfTest = process.argv.length === 3 && process.argv[2] === "--self-test";
if (process.argv.length > 2 && !selfTest) {
  throw new Error("unsupported bridge mode");
}

function frameReader(stream) {
  const iterator = stream[Symbol.asyncIterator]();
  let buffered = Buffer.alloc(0);
  return async (length) => {
    while (buffered.length < length) {
      const next = await iterator.next();
      if (next.done) throw new Error("Rust bridge closed a bounded frame early");
      buffered = Buffer.concat([buffered, next.value]);
    }
    const body = buffered.subarray(0, length);
    buffered = buffered.subarray(length);
    return body;
  };
}

async function readFrame(read) {
  const prefix = await read(4);
  const length = prefix.readUInt32LE(0);
  if (length === 0 || length > MAX_XML_BYTES) {
    throw new Error("Rust bridge frame exceeded the fixed bound");
  }
  return await read(length);
}

function writeFrame(stream, body) {
  if (!(body instanceof Uint8Array) || body.length === 0 || body.length > MAX_XML_BYTES) {
    throw new Error("invalid fixed-size XML bridge response");
  }
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32LE(body.length);
  stream.write(prefix);
  stream.end(body);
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
      peerManifest,
      "--bin",
      "xml_pipe",
      ...(selfTest ? ["--", "--self-test"] : []),
    ],
    {
      stdio: ["pipe", "pipe", "ignore"],
      env: process.env,
    },
  );

  const input = await readFrame(frameReader(child.stdout));
  let jsMismatch = false;
  let response = input;

  if (!selfTest) {
    try {
      const publicModule = pathToFileURL(resolve(process.cwd(), "npm/keepass/mod.js"));
      const api = await import(publicModule.href);
      if (typeof api.importXml !== "function" ||
        typeof api.exportSemanticXml !== "function") {
        throw new Error("compiled public XML API is unavailable");
      }
      const xml = new TextDecoder("utf-8", { fatal: true }).decode(input);
      const database = await api.importXml(xml, { legacyBinaryReferences: true });
      const entry = database.root.entries[0];
      assert.equal(database.root.name, "bridge-group-marker");
      assert.ok(entry, "synthetic entry was not parsed");
      assert.equal(
        entry.fields.find((field) => field.key === "Title")?.value,
        "title-marker",
      );
      assert.equal(
        entry.fields.find((field) => field.key === "URL")?.value,
        "https://standard.invalid/synthetic",
      );
      assert.equal(entry.overrideUrl, "{USERNAME}@override.invalid");
      assert.equal(
        database.root.lastTopVisibleEntryId.toBase64(),
        "EREREREREREREREREREREQ==",
      );
      for (const candidate of [entry, entry.history[0]]) {
        const binary = database.binaries[candidate.attachments[0].reference];
        assert.deepEqual([...binary.data], [1, 2, 3]);
      }
      assert.equal(database.meta.historyMaxItems, -1);
      response = api.exportSemanticXml(database);
    } catch {
      // Send a valid bridge frame so the Rust peer always completes its check;
      // report compatibility generically rather than printing fixture content.
      jsMismatch = true;
    }
  }

  writeFrame(child.stdin, response);
  const [code] = await new Promise((resolvePromise, reject) => {
    child.once("error", () => reject(new Error("could not start Rust bridge")));
    child.once("close", (status, signal) => {
      if (signal !== null) reject(new Error("Rust bridge terminated unexpectedly"));
      else resolvePromise([status]);
    });
  });
  if (code !== 0) throw new Error("Rust rejected the JS XML round trip");
  if (jsMismatch) throw new Error("compiled public JS KeePass XML API did not meet the synthetic semantic gate");
  process.stdout.write(selfTest
    ? "Rust pipe protocol self-test passed\n"
    : "Rust-to-JS-to-Rust synthetic XML gate passed\n");
}

await main();
