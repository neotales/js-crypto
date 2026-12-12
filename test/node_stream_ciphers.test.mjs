import assert from "node:assert/strict";
import test from "node:test";
import { chacha20Poly1305Decrypt, chacha20Poly1305Encrypt } from "../npm/crypto/mod.js";

function snapshot(bytes) {
  return Buffer.from(bytes);
}

function assertUnchanged(inputs, snapshots) {
  for (const [index, input] of inputs.entries()) {
    assert.deepEqual(Uint8Array.from(input), Uint8Array.from(snapshots[index]));
  }
}

function assertNoRangeAlias(output, inputs) {
  const outputStart = output.byteOffset;
  const outputEnd = outputStart + output.byteLength;
  for (const input of inputs) {
    if (output.buffer !== input.buffer) continue;
    const inputStart = input.byteOffset;
    const inputEnd = inputStart + input.byteLength;
    assert.ok(
      outputEnd <= inputStart || inputEnd <= outputStart,
      "result byte range overlaps a caller input byte range",
    );
  }
}

test("npm ChaCha20-Poly1305 handles bounded Buffer views without aliasing", () => {
  const keyBacking = Buffer.alloc(48, 0xa5);
  const key = keyBacking.subarray(8, 40);
  const nonceBacking = Buffer.alloc(28, 0xb6);
  const nonce = nonceBacking.subarray(8, 20);
  const aadBacking = Buffer.alloc(20, 0xc7);
  const aad = aadBacking.subarray(5, 14);
  const plaintextBacking = Buffer.alloc(32, 0xd8);
  const plaintext = plaintextBacking.subarray(7, 19);
  const inputs = [key, nonce, aad, plaintext];
  const backing = [keyBacking, nonceBacking, aadBacking, plaintextBacking];
  const before = backing.map(snapshot);
  const inputBefore = inputs.map(snapshot);

  const sealed = chacha20Poly1305Encrypt(key, nonce, plaintext, aad);
  assert.equal(sealed.length, plaintext.length + 16);
  assertNoRangeAlias(sealed, inputs);
  assertUnchanged(inputs, inputBefore);
  assertUnchanged(backing, before);
  const sealedBefore = snapshot(sealed);
  const opened = chacha20Poly1305Decrypt(key, nonce, sealed, aad);
  assertNoRangeAlias(opened, [...inputs, sealed]);
  assert.deepEqual(opened, Uint8Array.from(plaintext));
  assert.deepEqual(Uint8Array.from(sealed), Uint8Array.from(sealedBefore));
  assertUnchanged(inputs, inputBefore);
  assertUnchanged(backing, before);

  const tampered = Buffer.from(sealed);
  tampered[0] ^= 1;
  const failedInputs = [...inputs, tampered];
  const failedBefore = failedInputs.map(snapshot);
  assert.throws(
    () => chacha20Poly1305Decrypt(key, nonce, tampered, aad),
    /authentication failed/,
  );
  assertUnchanged(failedInputs, failedBefore);
  assertUnchanged(backing, before);
  assert.throws(() => chacha20Poly1305Decrypt(key, nonce, sealed, null), TypeError);
});
