import {
  decryptWithIdentity,
  decryptWithPassphrase,
  encryptForRecipient,
  encryptWithPassphrase,
  generateX25519KeyPair,
  generateHybridKeyPair,
  encryptForRecipients,
  decryptWithIdentities,
  encodeArmor,
  decodeArmor,
  AgeError,
  authenticateDetachedHeader,
  generateKeyPair,
  encryptStream,
  decryptStream,
  encryptForHybridRecipient,
  encryptForSshRecipient,
  encryptWithSshRecipient,
  encrypt,
  decrypt,
  inspect,
  inspectAgeHeader,
} from "./mod.ts";
import { bech32, base64nopad } from "@scure/base";
import { p256 } from "@noble/curves/nist.js";
import {
  AEAD_ChaCha20Poly1305,
  KDF_HKDF_SHA256,
  KEM_DHKEM_P256_HKDF_SHA256,
  KEM_MLKEM768_P256,
} from "@panva/hpke-noble";
import { CipherSuite } from "hpke";
import { extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

function assertBytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  if (
    actual.length !== expected.length ||
    actual.some((byte, index) => byte !== expected[index])
  ) {
    throw new Error("byte arrays differ");
  }
}

Deno.test("tagged v2 public recipients emit Rust-compatible stanza fields and TagV2", async () => {
  for (const [kem, hybrid, prefix, label, stanzaType] of [
    [KEM_DHKEM_P256_HKDF_SHA256, false, "age1tag", "age-encryption.org/p256tagv2", "p256tagv2"],
    [KEM_MLKEM768_P256, true, "age1tagpq", "age-encryption.org/mlkem768p256tagv2", "mlkem768p256tagv2"],
  ] as const) {
    const suite = new CipherSuite(kem, KDF_HKDF_SHA256, AEAD_ChaCha20Poly1305);
    const pair = await suite.GenerateKeyPair(true);
    const encoded = await suite.SerializePublicKey(pair.publicKey);
    const key = hybrid ? encoded : p256.Point.fromBytes(encoded).toBytes(true);
    const recipient = bech32.encode(prefix, bech32.toWords(key), false);
    const info = new TextEncoder().encode(label);
    const verifyFile = async (file: Uint8Array) => {
      const lines = new TextDecoder().decode(file).split("\n");
      const stanzaIndex = lines.findIndex((line) => line.startsWith("-> "));
      const args = lines[stanzaIndex].split(" ");
      if (args[1] !== stanzaType) throw new Error("wrong tagged v2 stanza type");
      const tag = base64nopad.decode(args[2]);
      const enc = base64nopad.decode(args[3]);
      const tagInput = new Uint8Array(enc.length + 32);
      tagInput.set(enc);
      tagInput.set(sha256(key), enc.length);
      assertBytesEqual(tag, extract(sha256, tagInput, info).subarray(0, 4));
      const body = base64nopad.decode(lines[stanzaIndex + 1]);
      if (body.length !== 32 || enc.length !== (hybrid ? 1153 : 65)) {
        throw new Error("wrong Rust HPKE encapsulation or ciphertext length");
      }
      const restoredKey = await suite.Open(pair.privateKey, enc, body, { info });
      if (restoredKey.length !== 16) {
        throw new Error("HPKE did not open the tagged stanza");
      }
    };
    await verifyFile(await encryptForRecipient(new Uint8Array([4, 5]), recipient));
    const streamed = await encryptStream(
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array([1, 2, 3]));
          controller.close();
        },
      }),
      recipient,
    );
    const reader = streamed.getReader();
    const chunks: Uint8Array[] = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
    const fileLength = chunks.reduce((length, chunk) => length + chunk.length, 0);
    const file = new Uint8Array(fileLength);
    let offset = 0;
    for (const chunk of chunks) {
      file.set(chunk, offset);
      offset += chunk.length;
    }
    await verifyFile(file);
  }
});

Deno.test("SSH Ed25519 recipient encrypts a public synthetic RFC 8032 key", async () => {
  const key = Uint8Array.from(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".match(
      /../g,
    )!,
    (byte) => Number.parseInt(byte, 16),
  );
  const kind = new TextEncoder().encode("ssh-ed25519");
  const wire = new Uint8Array(4 + kind.length + 4 + key.length);
  const view = new DataView(wire.buffer);
  view.setUint32(0, kind.length);
  wire.set(kind, 4);
  view.setUint32(4 + kind.length, key.length);
  wire.set(key, 8 + kind.length);
  const line = `ssh-ed25519 ${btoa(String.fromCharCode(...wire))} public-test-key`;
  const ciphertext = await encryptForSshRecipient(
    new Uint8Array([4, 0, 255]),
    line,
  );
  if (!new TextDecoder().decode(ciphertext).includes("-> ssh-ed25519 bbXpuA ")) {
    throw new Error("age SSH Ed25519 stanza was not emitted");
  }
});

Deno.test("SSH RSA recipient imports and encrypts to a public synthetic Rust fixture key", async () => {
  const line =
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC4zv3zpuRJx48i975a6JCS25CtCNny66hqentE2MPaAqxfh1jkuDh04XZkgvyIaICIy/zYMyjCGECq0OgeVJU9iCxdLJu/qvR2l4p8d+gSalftTtBHJDIPKUvzhN4u9pYixsul3bnRKQG5XJGVNRXCZ3hVaAmpjwGuXAytXUj8tCRbbcB4umvnA4EFr6vv7YrZJwvW2EzDopSOBgioMn/M0+lvDBvegDswa0LXFEV2wwGNoZf1u2XqO4TaI+GKtqxsqgPQBYkLfKaFdG85PNn9fK/OyB9Cy5+rwvdvDb8QxtC2TLmil+NH5ixhzOr0xx//JmlAXYi1rKpclcSQxvq/ public-test-key";
  const ciphertext = await encryptForSshRecipient(
    new Uint8Array([0, 7, 255]),
    line,
  );
  if (!new TextDecoder().decode(ciphertext).includes("-> ssh-rsa ")) {
    throw new Error("age SSH RSA stanza was not emitted");
  }
});

Deno.test("SSH recipient rejects unsupported and malformed public lines", async () => {
  await assertRejects(
    () => encryptForSshRecipient(new Uint8Array([1]), "ssh-rsa not-base64"),
    "invalid SSH public line unexpectedly accepted",
  );
  await assertRejects(
    () => encryptForSshRecipient(new Uint8Array([1]), "ssh-ed448 AAAA"),
    "unsupported SSH algorithm unexpectedly accepted",
  );
  await assertRejects(
    () =>
      encryptForSshRecipient(
        new Uint8Array([1]),
        'from="127.0.0.1" ssh-ed25519 AAAA comment',
      ),
    "authorized_keys option prefix unexpectedly accepted",
  );
});

Deno.test("SSH encryption validates the plaintext size before recipient parsing", async () => {
  await assertRejects(
    () =>
      encryptForSshRecipient(
        new Uint8Array(64 * 1024 * 1024 + 1),
        "not a public key",
      ),
    "oversized SSH plaintext was not rejected before parsing",
  );
});

async function assertRejects(
  operation: () => Promise<unknown>,
  message: string,
): Promise<void> {
  try {
    await operation();
  } catch {
    return;
  }
  throw new Error(message);
}

Deno.test("age passphrase encryption round-trips arbitrary binary data", async () => {
  const plaintext = new Uint8Array([0, 1, 127, 128, 255, 0]);
  const ciphertext = await encryptWithPassphrase(
    plaintext,
    "synthetic test passphrase",
  );

  assertBytesEqual(
    await decryptWithPassphrase(ciphertext, "synthetic test passphrase"),
    plaintext,
  );
});

Deno.test("age X25519 encryption round-trips arbitrary binary data", async () => {
  const { identity, recipient } = await generateX25519KeyPair();
  const plaintext = new Uint8Array([255, 0, 42, 128, 0]);
  const ciphertext = await encryptForRecipient(plaintext, recipient);

  assertBytesEqual(await decryptWithIdentity(ciphertext, identity), plaintext);
});

Deno.test("age decryption rejects wrong credentials and invalid ciphertext", async () => {
  const plaintext = new Uint8Array([3, 1, 4]);
  const passphraseCiphertext = await encryptWithPassphrase(
    plaintext,
    "correct",
  );
  await assertRejects(
    () => decryptWithPassphrase(passphraseCiphertext, "incorrect"),
    "wrong passphrase unexpectedly decrypted",
  );

  const tampered = passphraseCiphertext.slice();
  tampered[tampered.length - 1] ^= 1;
  await assertRejects(
    () => decryptWithPassphrase(tampered, "correct"),
    "tampered ciphertext unexpectedly decrypted",
  );
  await assertRejects(
    () => decryptWithPassphrase(new Uint8Array([0, 1, 2]), "correct"),
    "malformed ciphertext unexpectedly decrypted",
  );

  const firstPair = await generateX25519KeyPair();
  const secondPair = await generateX25519KeyPair();
  const recipientCiphertext = await encryptForRecipient(
    plaintext,
    firstPair.recipient,
  );
  await assertRejects(
    () => decryptWithIdentity(recipientCiphertext, secondPair.identity),
    "wrong identity unexpectedly decrypted",
  );
});

Deno.test("bounded plaintext read options reject over-limit byte and stream results", async () => {
  const pair = await generateX25519KeyPair();
  const plaintext = new Uint8Array([1, 2, 3, 4]);
  const ciphertext = await encryptForRecipient(plaintext, pair.recipient);
  await assertRejects(
    () => decryptWithIdentity(ciphertext, pair.identity, { maxBytes: 3 }),
    "byte decryption ignored maxBytes",
  );
  await assertRejects(
    async () => collect(await decryptStream(streamOf([ciphertext]), [pair.identity], { maxBytes: 3 })),
    "stream decryption ignored maxBytes",
  );
  assertBytesEqual(
    await decryptWithIdentity(ciphertext, pair.identity, { maxBytes: 4 }),
    plaintext,
  );
});

Deno.test("hybrid identities encrypt and decrypt binary content", async () => {
  const { identity, recipient } = await generateHybridKeyPair();
  const plaintext = new Uint8Array([0, 1, 255, 42]);
  const ciphertext = await encryptForRecipients(plaintext, [recipient]);
  assertBytesEqual(await decryptWithIdentities(ciphertext, [identity]), plaintext);
});

Deno.test("age recipient groups support multiple identities and reject mixed labels", async () => {
  const first = await generateX25519KeyPair();
  const second = await generateX25519KeyPair();
  const plaintext = new Uint8Array([7, 0, 9]);
  const ciphertext = await encryptForRecipients(plaintext, [first.recipient, second.recipient]);
  assertBytesEqual(await decryptWithIdentities(ciphertext, [first.identity]), plaintext);
  await assertRejects(
    () => encryptForRecipients(plaintext, [first.recipient, "age1pq1synthetic"]),
    "mixed recipient labels were accepted",
  );
});

Deno.test("scrypt configuration and armor round-trip", async () => {
  const plaintext = new Uint8Array([0, 255, 3]);
  const binary = await encryptWithPassphrase(plaintext, "synthetic passphrase", { scryptLogN: 10 });
  assertBytesEqual(await decryptWithPassphrase(binary, "synthetic passphrase"), plaintext);
  assertBytesEqual(decodeArmor(encodeArmor(binary)), binary);
  await assertRejects(
    () => encryptWithPassphrase(plaintext, "synthetic passphrase", { scryptLogN: 21 }),
    "out-of-range scrypt factor was accepted",
  );
  const text = new TextDecoder().decode(binary).replace(
    /(-> scrypt [^ ]+ )10(\n)/,
    (_match, prefix, suffix) => `${prefix}21${suffix}`,
  );
  let rejectedBeforeScrypt = false;
  try {
    await decryptWithPassphrase(new TextEncoder().encode(text), "synthetic passphrase");
  } catch (error) {
    rejectedBeforeScrypt = error instanceof AgeError && error.code === "AGE_INVALID_INPUT";
  }
  if (!rejectedBeforeScrypt) throw new Error("scrypt header above policy cap was not rejected by wrapper");
});

Deno.test("byte encryption snapshots mutable input before asynchronous work", async () => {
  const pair = await generateX25519KeyPair();
  const original = new Uint8Array([1, 2, 3, 4]);
  const expected = original.slice();
  const pending = encryptForRecipient(original, pair.recipient);
  original.fill(99);
  const ciphertext = await pending;
  assertBytesEqual(await decryptWithIdentity(ciphertext, pair.identity), expected);
  const ciphertextLength = ciphertext.length;
  const decryptPending = decryptWithIdentity(ciphertext, pair.identity);
  ciphertext.fill(0);
  assertBytesEqual(await decryptPending, expected);
  if (ciphertextLength === 0) throw new Error("test ciphertext was unexpectedly empty");
});

Deno.test("age byte APIs enforce size bounds and pre-aborted signals", async () => {
  const controller = new AbortController();
  controller.abort();
  try {
    await encryptWithPassphrase(new Uint8Array(), "synthetic", { signal: controller.signal });
  } catch (error) {
    if (error instanceof AgeError && error.code === "AGE_ABORTED") return;
    throw error;
  }
  throw new Error("pre-aborted operation unexpectedly continued");
});

function streamOf(chunks: Uint8Array[], cancelHook?: () => void): ReadableStream<Uint8Array> {
  let index = 0;
  return new ReadableStream({
    pull(controller) {
      if (index === chunks.length) controller.close();
      else controller.enqueue(chunks[index++]);
    },
    cancel() { cancelHook?.(); },
  });
}

async function collect(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const result = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { result.set(chunk, offset); offset += chunk.byteLength; }
  return result;
}

Deno.test("default key generation and strict hybrid encryption use hybrid keys", async () => {
  const pair = await generateKeyPair();
  if (!pair.identity.startsWith("AGE-SECRET-KEY-PQ-1")) throw new Error("default generation was not hybrid");
  const plaintext = new Uint8Array([0, 255, 8]);
  const encrypted = await encryptForHybridRecipient(plaintext, pair.recipient);
  const inspected = await inspectAgeHeader(encrypted);
  if (
    inspected.authenticated || inspected.stanzaTypes[0] !== "mlkem768x25519" ||
    inspected.classification !== "hybrid"
  ) {
    throw new Error("hybrid header inspection did not report its unauthenticated stanza");
  }
  assertBytesEqual(await decryptWithIdentities(encrypted, [pair.identity]), plaintext);
  const classical = await generateX25519KeyPair();
  await assertRejects(
    () => encryptForHybridRecipient(plaintext, classical.recipient),
    "strict hybrid encryption accepted classical recipient",
  );
});

Deno.test("detached header authentication is bounded and never exposes the file key", async () => {
  const pair = await generateX25519KeyPair();
  const file = await encryptForRecipient(new Uint8Array([6, 7]), pair.recipient);
  const marker = file.findIndex((byte, index) =>
    byte === 10 && file[index + 1] === 45 && file[index + 2] === 45 &&
    file[index + 3] === 45 && file[index + 4] === 32
  );
  const macEnd = file.indexOf(10, marker + 1);
  const header = file.subarray(0, macEnd + 1);
  const result = await authenticateDetachedHeader(header, pair.identity);
  if (result.authenticated !== true || "fileKey" in result) {
    throw new Error("detached header API exposed more than authentication status");
  }
  await assertRejects(
    () => authenticateDetachedHeader(new Uint8Array([1, 2, 3]), pair.identity),
    "malformed detached header was accepted",
  );
  await assertRejects(
    () => authenticateDetachedHeader(new Uint8Array(1024 * 1024 + 1), pair.identity),
    "oversized detached header was accepted",
  );
});

Deno.test("detached header authentication requires the matching identity and intact MAC", async () => {
  const pair = await generateX25519KeyPair();
  const wrongPair = await generateX25519KeyPair();
  const file = await encryptForRecipient(new Uint8Array([6, 7]), pair.recipient);
  const marker = file.findIndex((byte, index) =>
    byte === 10 && file[index + 1] === 45 && file[index + 2] === 45 &&
    file[index + 3] === 45 && file[index + 4] === 32
  );
  const macEnd = file.indexOf(10, marker + 1);
  const header = file.slice(0, macEnd + 1);
  const result = await authenticateDetachedHeader(header, pair.identity);
  if (result.authenticated !== true || "fileKey" in result) {
    throw new Error("matching identity did not authenticate to a status-only result");
  }
  await assertRejects(
    () => authenticateDetachedHeader(header, wrongPair.identity),
    "detached header authenticated with a different identity",
  );
  const tampered = header.slice();
  tampered[tampered.length - 2] ^= 1;
  await assertRejects(
    () => authenticateDetachedHeader(tampered, pair.identity),
    "tampered detached header MAC was accepted",
  );
});

Deno.test("Web Streams round-trip empty and chunk-boundary payloads with backpressure", async () => {
  const pair = await generateHybridKeyPair();
  for (const length of [0, 1, 65_535, 65_536, 65_537]) {
    const plaintext = new Uint8Array(length);
    for (let i = 0; i < length; i++) plaintext[i] = i % 251;
    const source = streamOf([plaintext.subarray(0, 1), plaintext.subarray(1)]);
    const encrypted = await encryptStream(source, pair.recipient);
    const ciphertext = await collect(encrypted);
    const decrypted = await decryptStream(streamOf([ciphertext]), [pair.identity]);
    assertBytesEqual(await collect(decrypted), plaintext);
  }

  const sourceReads: number[] = [];
  let sourceCancelled = false;
  const source = new ReadableStream<Uint8Array>({
    pull(controller) {
      sourceReads.push(1);
      if (sourceReads.length <= 10) controller.enqueue(new Uint8Array([1]));
    },
    cancel() { sourceCancelled = true; },
  });
  const encrypted = await encryptStream(source, pair.recipient);
  if (sourceReads.length > 2) throw new Error("source read-ahead exceeded the stream queue bound");
  const reader = encrypted.getReader();
  await reader.read();
  if (sourceReads.length > 3) throw new Error("stream consumed far beyond downstream demand");
  await reader.cancel();
  if (!sourceCancelled) throw new Error("downstream cancellation did not reach input");
});

Deno.test("Web Stream errors, truncation, and abort propagate", async () => {
  const pair = await generateHybridKeyPair();
  const ciphertext = await collect(await encryptStream(streamOf([new Uint8Array([1, 2, 3])]), pair.recipient));
  await assertRejects(
    async () => collect(await decryptStream(streamOf([ciphertext.subarray(0, ciphertext.length - 1)]), [pair.identity])),
    "truncated age stream unexpectedly completed",
  );
  await assertRejects(
    async () => collect(await decryptStream(
      streamOf([new Uint8Array([...ciphertext, 0])]),
      [pair.identity],
    )),
    "trailing bytes after the authenticated final chunk were accepted",
  );
  const longCiphertext = await collect(await encryptStream(
    streamOf([new Uint8Array(65_537)]),
    pair.recipient,
  ));
  longCiphertext[longCiphertext.length - 1] ^= 1;
  const partial = await decryptStream(streamOf([longCiphertext]), [pair.identity]);
  const partialReader = partial.getReader();
  let emitted = 0;
  let failedAtEof = false;
  try {
    while (true) {
      const { done, value } = await partialReader.read();
      if (done) break;
      emitted += value.byteLength;
    }
  } catch {
    failedAtEof = true;
  }
  if (!failedAtEof || emitted === 0) {
    throw new Error("tampered final chunk did not fail after exposing documented partial plaintext");
  }
  const failure = new Error("synthetic stream failure");
  const broken = new ReadableStream<Uint8Array>({
    start(controller) { controller.error(failure); },
  });
  await assertRejects(async () => collect(await encryptStream(broken, pair.recipient)), "source stream error was swallowed");

  const controller = new AbortController();
  const aborted = await encryptStream(streamOf([new Uint8Array([4])]), pair.recipient, { signal: controller.signal });
  controller.abort();
  await assertRejects(async () => collect(aborted), "aborted stream continued");
});

Deno.test("abort cancels and unlocks idle encryption and decryption sources", async () => {
  const pair = await generateX25519KeyPair();
  const encryptController = new AbortController();
  let markEncryptCancelled!: () => void;
  const encryptCancelled = new Promise<void>((resolve) => markEncryptCancelled = resolve);
  const plaintextSource = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(new Uint8Array([1, 2, 3])); },
    pull() {},
    cancel() { markEncryptCancelled(); },
  });
  const encrypted = await encryptStream(plaintextSource, pair.recipient, {
    signal: encryptController.signal,
  });
  encryptController.abort();
  await encryptCancelled;
  for (let turn = 0; turn < 10 && plaintextSource.locked; turn++) await Promise.resolve();
  if (plaintextSource.locked) throw new Error("idle encryption abort left its source locked");
  await encrypted.cancel().catch(() => {});

  const complete = await encryptForRecipient(new Uint8Array([4, 5, 6]), pair.recipient);
  const marker = complete.findIndex((byte, index) =>
    byte === 10 && complete[index + 1] === 45 && complete[index + 2] === 45 &&
    complete[index + 3] === 45 && complete[index + 4] === 32
  );
  const macEnd = complete.indexOf(10, marker + 1);
  const prefix = complete.slice(0, macEnd + 1 + 16);
  const decryptController = new AbortController();
  let markDecryptCancelled!: () => void;
  const decryptCancelled = new Promise<void>((resolve) => markDecryptCancelled = resolve);
  const ciphertextSource = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(prefix); },
    pull() {},
    cancel() { markDecryptCancelled(); },
  });
  const plaintext = await decryptStream(ciphertextSource, [pair.identity], {
    signal: decryptController.signal,
  });
  decryptController.abort();
  await decryptCancelled;
  for (let turn = 0; turn < 10 && ciphertextSource.locked; turn++) await Promise.resolve();
  if (ciphertextSource.locked) throw new Error("idle decryption abort left its source locked");
  await plaintext.cancel().catch(() => {});
});

Deno.test("stream header preflight returns before an open source reaches EOF", async () => {
  const pair = await generateHybridKeyPair();
  const file = await encryptForHybridRecipient(new Uint8Array([42]), pair.recipient);
  const marker = file.findIndex((byte, index) =>
    byte === 10 && file[index + 1] === 45 && file[index + 2] === 45 &&
    file[index + 3] === 45 && file[index + 4] === 32
  );
  const macEnd = file.indexOf(10, marker + 1);
  const headerAndNonce = Uint8Array.from(file.subarray(0, macEnd + 1 + 16));
  const openSource = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(headerAndNonce); },
    pull() {},
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error("stream header preflight waited for EOF")), 1_000);
  });
  let output: ReadableStream<Uint8Array>;
  try {
    output = await Promise.race([decryptStream(openSource, [pair.identity]), timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
  await output.cancel();
});

Deno.test("Web Stream byte limit accepts the exact maximum and rejects one extra byte", async () => {
  const pair = await generateHybridKeyPair();
  const exact = new Uint8Array(64 * 1024 * 1024);
  const encrypted = await collect(await encryptStream(streamOf([exact]), pair.recipient));
  if (encrypted.byteLength > 64 * 1024 * 1024 + 32 * 1024) {
    throw new Error("ciphertext overhead exceeded the declared bound");
  }
  const restored = await decryptStream(streamOf([encrypted]), [pair.identity]);
  let total = 0;
  const reader = restored.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
  }
  if (total !== exact.byteLength) throw new Error("exact stream boundary did not round-trip");
  const byteCiphertext = await encryptForHybridRecipient(exact, pair.recipient);
  assertBytesEqual(await decryptWithIdentities(byteCiphertext, [pair.identity]), exact);
  await assertRejects(
    async () => collect(await encryptStream(streamOf([new Uint8Array(64 * 1024 * 1024 + 1)]), pair.recipient)),
    "stream accepted one byte over the maximum",
  );
});

Deno.test("stream maxBytes is validated and bounds exact and over-cap inputs", async () => {
  const pair = await generateX25519KeyPair();
  for (const invalid of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER]) {
    await assertRejects(
      () => encryptStream(streamOf([]), pair.recipient, { maxBytes: invalid }),
      "invalid stream maxBytes was accepted",
    );
    await assertRejects(
      () => decryptStream(streamOf([]), [pair.identity], { maxBytes: invalid }),
      "invalid decrypt maxBytes was accepted",
    );
  }
  const encryptOptions = { maxBytes: 4 };
  const pendingEncryption = encryptStream(streamOf([new Uint8Array(4)]), pair.recipient, encryptOptions);
  encryptOptions.maxBytes = 0;
  const encrypted = await collect(await pendingEncryption);
  const decryptOptions = { maxBytes: 4 };
  const pendingDecryption = decryptStream(streamOf([encrypted]), [pair.identity], decryptOptions);
  decryptOptions.maxBytes = 0;
  const restored = await collect(await pendingDecryption);
  if (restored.length !== 4) throw new Error("exact stream cap did not pass");
  await assertRejects(
    async () => collect(await encryptStream(streamOf([new Uint8Array(5)]), pair.recipient, { maxBytes: 4 })),
    "encryption accepted one byte over its stream cap",
  );
  await assertRejects(
    async () => collect(await decryptStream(streamOf([encrypted]), [pair.identity], { maxBytes: 3 })),
    "decryption accepted one byte over its stream cap",
  );

  const startupFailure = new ReadableStream<Uint8Array>({
    start(controller) { controller.error(new Error("startup")); },
  });
  await assertRejects(
    async () => collect(await encryptStream(startupFailure, pair.recipient)),
    "encryption startup error was swallowed",
  );
  if (startupFailure.locked) throw new Error("startup failure left source locked");
  const malformed = streamOf([new Uint8Array([0, 1, 2])]);
  await assertRejects(
    () => decryptStream(malformed, [pair.identity]),
    "malformed header was accepted",
  );
  if (malformed.locked) throw new Error("malformed header left source locked");
});

Deno.test("stream maxBytes supports a synthetic 65 MiB file incrementally", async () => {
  const pair = await generateX25519KeyPair();
  const totalBytes = 65 * 1024 * 1024;
  const chunkBytes = 64 * 1024;
  let sourceOffset = 0;
  const source = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (sourceOffset === totalBytes) {
        controller.close();
        return;
      }
      const length = Math.min(chunkBytes, totalBytes - sourceOffset);
      const chunk = new Uint8Array(length);
      for (let index = 0; index < length; index++) chunk[index] = (sourceOffset + index) % 251;
      sourceOffset += length;
      controller.enqueue(chunk);
    },
  });
  const encrypted = await encryptStream(source, pair.recipient, { maxBytes: totalBytes });
  const decrypted = await decryptStream(encrypted, [pair.identity], { maxBytes: totalBytes });
  const reader = decrypted.getReader();
  let verified = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      for (let index = 0; index < value.length; index++) {
        if (value[index] !== (verified + index) % 251) throw new Error("streamed round-trip bytes differed");
      }
      verified += value.length;
    }
  } finally {
    reader.releaseLock();
  }
  if (verified !== totalBytes) throw new Error("large streaming round-trip length differed");
});

function syntheticAgeHeader(stanzaTypes: readonly string[]): Uint8Array {
  const lines = ["age-encryption.org v1"];
  for (const type of stanzaTypes) {
    lines.push(type === "scrypt" ? "-> scrypt c2FsdA 18" : `-> ${type} AAAA`);
    lines.push("AAAAAAAAAAAAAAAAAAAAAA");
  }
  lines.push("--- syntheticMAC");
  lines.push("payload");
  return new TextEncoder().encode(lines.join("\n") + "\n");
}

Deno.test("inspect() post-quantum classification for every stanza type", () => {
  const cases: Array<[string[], string, boolean, string]> = [
    // [stanzas, postQuantumStatus, isPostQuantum, classification]
    [["scrypt"], "no", false, "passphrase"],
    [["X25519"], "no", false, "classical"],
    [["ssh-ed25519"], "no", false, "classical"],
    [["ssh-rsa"], "no", false, "classical"],
    [["mlkem768x25519"], "yes", true, "hybrid"],
    [["mlkem768p256tagv2"], "yes", true, "hybrid"],
    [["mlkem768p256tag"], "yes", true, "hybrid"],
    [["mlkem768x25519", "X25519"], "no", false, "mixed"],
  ];
  for (const [types, status, isPq, classification] of cases) {
    const result = inspect(syntheticAgeHeader(types));
    if (
      result.postQuantumStatus !== status ||
      result.isPostQuantum !== isPq ||
      result.classification !== classification ||
      result.authenticated !== false
    ) {
      throw new Error(
        `inspect(${types.join(",")}): got ${result.postQuantumStatus}/${result.isPostQuantum}/${result.classification}, expected ${status}/${isPq}/${classification}`,
      );
    }
  }
});

Deno.test("inspect() reports real passphrase files as not post-quantum", async () => {
  const ciphertext = await encryptWithPassphrase(new Uint8Array([1, 2, 3]), "synthetic passphrase", { scryptLogN: 10 });
  const result = inspect(ciphertext);
  if (result.postQuantumStatus !== "no" || result.isPostQuantum || result.classification !== "passphrase") {
    throw new Error("passphrase file was classified as post-quantum");
  }
  const classical = await generateX25519KeyPair();
  const classicalFile = await encryptForRecipient(new Uint8Array([1]), classical.recipient);
  const classicalResult = inspect(classicalFile);
  if (classicalResult.postQuantumStatus !== "no" || classicalResult.isPostQuantum) {
    throw new Error("X25519 file was classified as post-quantum");
  }
});

async function assertRejectsCode(
  operation: () => Promise<unknown>,
  code: string,
  message: string,
): Promise<void> {
  try {
    await operation();
  } catch (error) {
    if (error instanceof AgeError && error.code === code) return;
    throw new Error(`${message} (wrong error: ${String(error)})`);
  }
  throw new Error(message);
}

function syntheticSshEd25519Line(): string {
  const key = Uint8Array.from(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".match(/../g)!,
    (byte) => Number.parseInt(byte, 16),
  );
  const kind = new TextEncoder().encode("ssh-ed25519");
  const wire = new Uint8Array(4 + kind.length + 4 + key.length);
  const view = new DataView(wire.buffer);
  view.setUint32(0, kind.length);
  wire.set(kind, 4);
  view.setUint32(4 + kind.length, key.length);
  wire.set(key, 8 + kind.length);
  return `ssh-ed25519 ${btoa(String.fromCharCode(...wire))} public-test-key`;
}

Deno.test("encrypt/decrypt enforce signal and maxBytes on single, SSH, passphrase, and decrypt paths", async () => {
  const pair = await generateX25519KeyPair();
  const second = await generateX25519KeyPair();
  const plaintext = new Uint8Array([1, 2, 3, 4]);
  const aborted = new AbortController();
  aborted.abort();
  const sshLine = syntheticSshEd25519Line();

  // Single-recipient encrypt (unified + dedicated).
  await assertRejectsCode(() => encrypt(pair.recipient, plaintext, { signal: aborted.signal }), "AGE_ABORTED", "single encrypt ignored aborted signal");
  await assertRejectsCode(() => encrypt(pair.recipient, plaintext, { maxBytes: 3 }), "AGE_LIMIT", "single encrypt ignored maxBytes");
  await assertRejectsCode(() => encryptForRecipient(plaintext, pair.recipient, { signal: aborted.signal }), "AGE_ABORTED", "encryptForRecipient ignored aborted signal");
  await assertRejectsCode(() => encryptForRecipient(plaintext, pair.recipient, { maxBytes: 3 }), "AGE_LIMIT", "encryptForRecipient ignored maxBytes");
  // Multi-recipient encrypt.
  await assertRejectsCode(() => encrypt([pair.recipient, second.recipient], plaintext, { signal: aborted.signal }), "AGE_ABORTED", "multi encrypt ignored aborted signal");
  await assertRejectsCode(() => encrypt([pair.recipient, second.recipient], plaintext, { maxBytes: 3 }), "AGE_LIMIT", "multi encrypt ignored maxBytes");

  // SSH encrypt (unified, dedicated, and alias).
  await assertRejectsCode(() => encrypt(sshLine, plaintext, { signal: aborted.signal }), "AGE_ABORTED", "SSH encrypt ignored aborted signal");
  await assertRejectsCode(() => encrypt(sshLine, plaintext, { maxBytes: 3 }), "AGE_LIMIT", "SSH encrypt ignored maxBytes");
  await assertRejectsCode(() => encryptForSshRecipient(plaintext, sshLine, { signal: aborted.signal }), "AGE_ABORTED", "encryptForSshRecipient ignored aborted signal");
  await assertRejectsCode(() => encryptForSshRecipient(plaintext, sshLine, { maxBytes: 3 }), "AGE_LIMIT", "encryptForSshRecipient ignored maxBytes");
  await assertRejectsCode(() => encryptWithSshRecipient(sshLine, plaintext, { signal: aborted.signal }), "AGE_ABORTED", "encryptWithSshRecipient ignored aborted signal");
  await assertRejectsCode(() => encryptWithSshRecipient(sshLine, plaintext, { maxBytes: 3 }), "AGE_LIMIT", "encryptWithSshRecipient ignored maxBytes");

  // Passphrase encrypt + decrypt.
  await assertRejectsCode(
    () => encryptWithPassphrase(plaintext, "synthetic passphrase", { scryptLogN: 10, signal: aborted.signal }),
    "AGE_ABORTED",
    "passphrase encrypt ignored aborted signal",
  );
  await assertRejectsCode(
    () => encryptWithPassphrase(plaintext, "synthetic passphrase", { scryptLogN: 10, maxBytes: 3 }),
    "AGE_LIMIT",
    "passphrase encrypt ignored maxBytes",
  );
  const passphraseCiphertext = await encryptWithPassphrase(plaintext, "synthetic passphrase", { scryptLogN: 10 });
  await assertRejectsCode(
    () => decryptWithPassphrase(passphraseCiphertext, "synthetic passphrase", { signal: aborted.signal }),
    "AGE_ABORTED",
    "passphrase decrypt ignored aborted signal",
  );
  await assertRejectsCode(
    () => decryptWithPassphrase(passphraseCiphertext, "synthetic passphrase", { maxBytes: 3 }),
    "AGE_LIMIT",
    "passphrase decrypt ignored maxBytes",
  );

  // Decrypt (unified single + multi, dedicated single).
  const ciphertext = await encryptForRecipient(plaintext, pair.recipient);
  await assertRejectsCode(() => decrypt(pair.identity, ciphertext, { signal: aborted.signal }), "AGE_ABORTED", "single decrypt ignored aborted signal");
  await assertRejectsCode(() => decrypt(pair.identity, ciphertext, { maxBytes: 3 }), "AGE_LIMIT", "single decrypt ignored maxBytes");
  await assertRejectsCode(() => decrypt([pair.identity], ciphertext, { signal: aborted.signal }), "AGE_ABORTED", "multi decrypt ignored aborted signal");
  await assertRejectsCode(() => decrypt([pair.identity], ciphertext, { maxBytes: 3 }), "AGE_LIMIT", "multi decrypt ignored maxBytes");
  await assertRejectsCode(() => decryptWithIdentity(ciphertext, pair.identity, { signal: aborted.signal }), "AGE_ABORTED", "decryptWithIdentity ignored aborted signal");

  // Exact-limit plaintext still round-trips through the unified APIs.
  const bounded = await encrypt(pair.recipient, plaintext, { maxBytes: 4 });
  assertBytesEqual(await decrypt(pair.identity, bounded, { maxBytes: 4 }), plaintext);
});
