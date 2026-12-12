import assert from "node:assert/strict";
import test from "node:test";
import { Encrypter } from "age-encryption";
import {
  AgeError,
  authenticateDetachedHeader,
  createAgeSeekReader,
  decryptWithIdentities,
  decryptWithIdentity,
  decryptWithPassphrase,
  encodeArmor,
  encryptForHybridRecipient,
  encryptForRecipient,
  encryptForRecipients,
  encryptWithPassphrase,
  generateHybridKeyPair,
  generateX25519KeyPair,
  inspectAgeHeader,
  openSeekableAge,
} from "../npm/age/mod.js";

async function mutateImmediately(input, operation) {
  const pending = operation(input);
  input.fill(0);
  return await pending;
}

function headerOnly(ciphertext) {
  ciphertext = Buffer.from(ciphertext);
  const marker = Buffer.from("\n--- ");
  const markerOffset = ciphertext.indexOf(marker);
  assert.notEqual(markerOffset, -1);
  const macEnd = ciphertext.indexOf(10, markerOffset + 1);
  assert.notEqual(macEnd, -1);
  return ciphertext.subarray(0, macEnd + 1);
}

function bech32Polymod(values) {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let index = 0; index < 5; index++) {
      if ((top >>> index) & 1) checksum ^= generators[index];
    }
  }
  return checksum >>> 0;
}

function validSyntheticTaggedRecipient() {
  const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const hrp = "age1tag";
  // Compressed secp256r1 generator public point; this is public test material.
  const publicKey = Buffer.from(
    "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "hex",
  );
  const data = [];
  let accumulator = 0;
  let bits = 0;
  for (const byte of publicKey) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      data.push((accumulator >>> bits) & 31);
    }
  }
  if (bits > 0) data.push((accumulator << (5 - bits)) & 31);
  const expanded = [
    ...[...hrp].map((character) => character.charCodeAt(0) >>> 5),
    0,
    ...[...hrp].map((character) => character.charCodeAt(0) & 31),
    ...data,
    0, 0, 0, 0, 0, 0,
  ];
  const polymod = bech32Polymod(expanded) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, index) => (polymod >>> (5 * (5 - index))) & 31);
  return `${hrp}1${[...data, ...checksum].map((value) => alphabet[value]).join("")}`;
}

test("Node Buffer inputs are copied exactly across asynchronous age APIs", async () => {
  const classical = await generateX25519KeyPair();
  const hybrid = await generateHybridKeyPair();
  const expected = Uint8Array.from([0, 17, 128, 255]);

  const xCiphertext = await mutateImmediately(Buffer.from(expected), (input) =>
    encryptForRecipient(input, classical.recipient));
  assert.deepEqual(await decryptWithIdentity(xCiphertext, classical.identity), expected);

  const multiCiphertext = await mutateImmediately(Buffer.from(expected), (input) =>
    encryptForRecipients(input, [classical.recipient]));
  assert.deepEqual(await decryptWithIdentities(multiCiphertext, [classical.identity]), expected);

  const hybridCiphertext = await mutateImmediately(Buffer.from(expected), (input) =>
    encryptForHybridRecipient(input, hybrid.recipient));
  assert.deepEqual(await decryptWithIdentity(hybridCiphertext, hybrid.identity), expected);

  const passphraseCiphertext = await mutateImmediately(Buffer.from(expected), (input) =>
    encryptWithPassphrase(input, "synthetic Buffer passphrase", { scryptLogN: 10 }));
  assert.deepEqual(
    await decryptWithPassphrase(passphraseCiphertext, "synthetic Buffer passphrase"),
    expected,
  );

  for (const [ciphertext, decrypt] of [
    [xCiphertext, (input) => decryptWithIdentity(input, classical.identity)],
    [xCiphertext, (input) => decryptWithIdentities(input, [classical.identity])],
    [passphraseCiphertext, (input) => decryptWithPassphrase(input, "synthetic Buffer passphrase")],
  ]) {
    const copied = await mutateImmediately(Buffer.from(ciphertext), decrypt);
    assert.deepEqual(copied, expected);
  }

  const headerBuffer = Buffer.from(headerOnly(xCiphertext));
  const authenticated = await mutateImmediately(
    headerBuffer,
    (header) => authenticateDetachedHeader(header, classical.identity),
  );
  assert.deepEqual(authenticated, { authenticated: true });

  const inspectBuffer = Buffer.from(xCiphertext);
  const inspected = await mutateImmediately(inspectBuffer, inspectAgeHeader);
  assert.equal(inspected.classification, "classical");
  assert.equal(inspected.authenticated, false);
});

test("tagged-classical recipients are explicitly unsupported, not a mixed security label", async () => {
  const classical = await generateX25519KeyPair();
  const tagged = validSyntheticTaggedRecipient();
  assert.match(tagged, /^age1tag1/);
  await assert.rejects(
    encryptForRecipients(new Uint8Array([1]), [classical.recipient, tagged]),
    (error) => error instanceof AgeError && error.code === "AGE_UNSUPPORTED_CAPABILITY",
  );
});

test("seek APIs open detached and combined files with bounded absolute reads", async () => {
  const pair = await generateX25519KeyPair();
  const plaintext = new Uint8Array(3 * 1024 * 1024 + 19);
  plaintext.forEach((_, index) => plaintext[index] = index & 255);
  const encrypter = new Encrypter();
  encrypter.addRecipient(pair.recipient);
  const ciphertext = await encrypter.encrypt(plaintext);
  const header = Buffer.from(headerOnly(ciphertext));
  const payload = ciphertext.subarray(header.length);

  function sourceFor(bytes, absoluteBase = 0) {
    const reads = [];
    return {
      size: bytes.length,
      reads,
      get bytesRead() {
        return reads.reduce((sum, read) => sum + read.length, 0);
      },
      async readAt(offset, length, signal) {
        reads.push({ offset: offset + absoluteBase, length, signal });
        return bytes.slice(offset, offset + length);
      },
    };
  }

  const detachedHeader = Buffer.from(header);
  const detachedSource = sourceFor(payload);
  const detachedPending = createAgeSeekReader(
    detachedHeader,
    pair.identity,
    detachedSource,
    { maxReadBytes: 4096, maxOutputBytes: 128 },
  );
  detachedHeader.fill(0);
  const detached = await detachedPending;
  const detachedBytes = await detached.readAt(2 * 65536 + 7, 39);
  assert.deepEqual(detachedBytes, plaintext.slice(2 * 65536 + 7, 2 * 65536 + 46));
  const detachedCopy = detachedBytes.slice();
  detachedBytes.fill(0);
  assert.deepEqual(
    await detached.readAt(2 * 65536 + 7, 39),
    detachedCopy,
  );
  detached.dispose();

  const combinedSource = sourceFor(ciphertext);
  const combined = await openSeekableAge(
    combinedSource,
    pair.identity,
    { maxReadBytes: 4096, maxOutputBytes: 128 },
  );
  assert.deepEqual(
    await combined.readAt(65536 + 11, 57),
    plaintext.slice(65536 + 11, 65536 + 68),
  );
  assert.ok(combinedSource.bytesRead < ciphertext.length);
  assert.ok(combinedSource.reads.every((read) => read.length <= 4096));
  assert.ok(
    combinedSource.reads.some((read) =>
      read.offset === header.length + 16 + 65536 + 16
    ),
    "payload read offsets must include the discovered header and STREAM framing",
  );
  combined.dispose();

  const invalidLimitSource = sourceFor(ciphertext);
  await assert.rejects(
    openSeekableAge(invalidLimitSource, pair.identity, { maxReadBytes: 0 }),
  );
  assert.equal(invalidLimitSource.reads.length, 0);
});
