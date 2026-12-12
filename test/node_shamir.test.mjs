import assert from "node:assert/strict";
import test from "node:test";
import { shamirCombine, shamirSplit } from "../jsr/crypto/shamir.ts";

test("Shamir leaves Buffer secrets and share values unchanged", () => {
  const parent = Buffer.from([0xaa, 0x11, 0x22, 0x33, 0xbb]);
  const originalParent = Buffer.from(parent);
  const secret = parent.subarray(1, 4);
  const overlappingNoise = secret.subarray(0, 1);
  assert.throws(
    () => shamirSplit(secret, 2, 3, () => overlappingNoise),
    /overlapping bytes/,
  );
  assert.deepEqual(parent, originalParent);

  const NativeUint8Array = globalThis.Uint8Array;
  const sharedOutput = Buffer.alloc(secret.length, 0x6e);
  const overlappingOutput = sharedOutput.subarray(0, 1);
  globalThis.Uint8Array = class extends NativeUint8Array {
    constructor(length, ...args) {
      if (length === secret.length) return sharedOutput;
      super(length, ...args);
    }
  };
  try {
    assert.throws(
      () => shamirSplit(secret, 2, 3, () => overlappingOutput),
      /overlapping bytes/,
    );
    assert.deepEqual(sharedOutput, Buffer.alloc(secret.length, 0x6e));
  } finally {
    globalThis.Uint8Array = NativeUint8Array;
  }

  const transferred = [];
  const shares = shamirSplit(secret, 2, 3, () => {
    const noise = Buffer.from([0x7d]);
    transferred.push(noise);
    return noise;
  });
  assert.deepEqual(parent, originalParent);
  assert.equal(transferred.length, secret.length);
  assert.ok(transferred.every((noise) => noise.every((byte) => byte === 0)));

  const bufferShares = shares.map((share) => ({
    index: share.index,
    value: Buffer.from(share.value),
  }));
  const before = bufferShares.map((share) => Buffer.from(share.value));
  const recovered = shamirCombine([bufferShares[0], bufferShares[2]]);
  assert.deepEqual(Buffer.from(recovered), originalParent.subarray(1, 4));
  assert.deepEqual(bufferShares.map((share) => share.value), before);
});
