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
  inspectAgeHeader,
} from "./mod.ts";

function assertBytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  if (
    actual.length !== expected.length ||
    actual.some((byte, index) => byte !== expected[index])
  ) {
    throw new Error("byte arrays differ");
  }
}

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
