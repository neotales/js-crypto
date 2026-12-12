import { openDatabase, saveDatabase, Field, ProtectedValue } from "../../../jsr/keepass/mod.ts";

const peer = Deno.args[0];
if (!peer) throw new Error("Pass the pinned Rust peer checkout path.");
const manifest = `${peer}/test/interop/keepass/Cargo.toml`;
const command = new Deno.Command("rustup", {
  args: ["run", "1.100.0", "cargo", "run", "--quiet", "--locked", "--offline", "--manifest-path", manifest, "--bin", "kdbx_pipe", "--", "--edit-modern"],
  stdin: "piped",
  stdout: "piped",
  stderr: "null",
});
const child = command.spawn();
const reader = child.stdout.getReader();
const writer = child.stdin.getWriter();
let pending = new Uint8Array();
async function read(length: number): Promise<Uint8Array> {
  while (pending.length < length) {
    const { value, done } = await reader.read();
    if (done) throw new Error("Rust KDBX peer closed before completing the fixed profile matrix.");
    const next = new Uint8Array(pending.length + value.length);
    next.set(pending);
    next.set(value, pending.length);
    pending = next;
  }
  const output = pending.slice(0, length);
  pending = pending.slice(length);
  return output;
}
async function writeFrame(bytes: Uint8Array): Promise<void> {
  const header = new Uint8Array(4);
  new DataView(header.buffer).setUint32(0, bytes.length, true);
  await writer.write(header);
  await writer.write(bytes);
}
const marker = new TextEncoder().encode("harmless-kdbx-marker-a84d");
const component = new Uint8Array(await crypto.subtle.digest("SHA-256", marker));
const compositeKey = new Uint8Array(await crypto.subtle.digest("SHA-256", component));
for (let ordinal = 0; ordinal < 6; ordinal++) {
  const tag = (await read(1))[0];
  if (tag !== ordinal) throw new Error("Rust KDBX peer emitted an unexpected ordinal.");
  const length = new DataView((await read(4)).buffer).getUint32(0, true);
  if (length === 0 || length > 1024 * 1024) throw new Error("Rust KDBX fixture exceeded its fixed bound.");
  const input = await read(length);
  const opened = await openDatabase(input, compositeKey, { maxBytes: 1024 * 1024, maxKdfRounds: 10_000_000 });
  const entry = opened.database.root.groups[0].entries[0];
  const title = entry.field("Title")!;
  entry.setField(new Field(
    "Title",
    ProtectedValue.fromText("edited-synthetic-entry"),
    title.protectedValue,
    title.protectInMemory,
  ));
  entry.title = "edited-synthetic-entry";
  const output = await saveDatabase(opened.database, compositeKey, opened.settings);
  opened.database.dispose();
  await writeFrame(output);
}
const terminal = (await read(1))[0];
if (terminal !== 0xff) throw new Error("Rust KDBX peer omitted its fixed terminator.");
await writer.close();
const status = await child.status;
compositeKey.fill(0);
component.fill(0);
if (!status.success) throw new Error("Rust rejected one or more rewritten synthetic profiles.");
console.log("Rust KDBX4 edit-modern matrix passed (6 synthetic profiles).");
