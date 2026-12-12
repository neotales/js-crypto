import assert from "node:assert/strict";
import test from "node:test";
import {
  readHashedBlocks,
  readKdbx3Header,
  readStreamStart,
  writeHashedBlocks,
  writeKdbx3Header,
} from "./codec.ts";

const template = {
  version: "3.1",
  cipher: new Uint8Array(16).fill(1),
  compression: 0,
  masterSeed: new Uint8Array(32).fill(2),
  transformSeed: new Uint8Array(32).fill(3),
  transformRounds: 1n,
  iv: new Uint8Array(16).fill(4),
  innerStreamKey: new Uint8Array(32).fill(5),
  streamStartBytes: new Uint8Array(32).fill(6),
  innerStreamId: 2,
};

test("Buffer input fields and stream-start remainder are independent copies", () => {
  const encoded = Buffer.from(writeKdbx3Header(template));
  const parsed = readKdbx3Header(encoded);
  encoded[15] ^= 0xff;
  assert.equal(parsed.cipher[0], 1);
  assert.deepEqual(parsed.unknownFields, []);

  const encrypted = Buffer.alloc(33);
  encrypted.fill(7, 0, 32);
  encrypted[32] = 8;
  const remainder = readStreamStart(encrypted, new Uint8Array(32).fill(7));
  encrypted[32] = 9;
  assert.equal(remainder[0], 8);
});

test("Buffer hashed-block inputs are snapshotted across asynchronous digest", async () => {
  const payload = Buffer.from([1, 2, 3, 4]);
  const writing = writeHashedBlocks(payload, 4);
  payload.fill(9);
  const frame = await writing;
  assert.deepEqual(await readHashedBlocks(frame), new Uint8Array([1, 2, 3, 4]));

  const input = Buffer.from(await writeHashedBlocks(new Uint8Array([5, 6]), 2));
  const reading = readHashedBlocks(input);
  input.fill(0, 40, 42);
  assert.deepEqual(await reading, new Uint8Array([5, 6]));
});
