import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const MAX_BYTES = 1024 * 1024;
const manifest = fileURLToPath(new URL("./Cargo.toml", import.meta.url));

function reader(stream) {
  const iterator = stream[Symbol.asyncIterator]();
  let buffered = Buffer.alloc(0);
  return async (length) => {
    while (buffered.length < length) {
      const next = await iterator.next();
      if (next.done) throw new Error("Rust KDBX pipe closed early");
      buffered = Buffer.concat([buffered, next.value]);
    }
    const bytes = buffered.subarray(0, length);
    buffered = buffered.subarray(length);
    return bytes;
  };
}

function writeFrame(stream, bytes) {
  const header = Buffer.alloc(4);
  header.writeUInt32LE(bytes.length);
  stream.write(header);
  stream.write(bytes);
}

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
    manifest,
    "--bin",
    "kdbx_pipe",
  ],
  { stdio: ["pipe", "pipe", "ignore"] },
);
const read = reader(child.stdout);
let cases = 0;
for (;;) {
  const tag = (await read(1))[0];
  if (tag === 0xff) break;
  if (tag !== cases || cases > 6) {
    throw new Error("Rust KDBX fixture sequence differed");
  }
  const length = (await read(4)).readUInt32LE(0);
  if (length === 0 || length > MAX_BYTES) {
    throw new Error("Rust KDBX fixture exceeded fixed bound");
  }
  const fixture = await read(length);
  writeFrame(child.stdin, fixture);
  cases++;
}
child.stdin.end();
if (cases !== 7) throw new Error("Rust KDBX fixture count differed");
const [status, signal] = await new Promise((resolve, reject) => {
  child.once("error", () => reject(new Error("could not start Rust KDBX peer")));
  child.once("close", (code, closeSignal) => resolve([code, closeSignal]));
});
if (signal !== null || status !== 0) {
  throw new Error("Rust KDBX peer rejected the pipe self-test");
}
process.stdout.write("Rust KDBX anonymous-pipe self-test passed (7 synthetic fixtures)\n");
