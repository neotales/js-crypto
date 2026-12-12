import {
  Encrypter,
  generateHybridIdentity,
  generateX25519Identity,
  identityToRecipient,
} from "age-encryption";
import {
  createAgeSeekReader,
  openSeekableAge,
  type AgePayloadSource,
} from "./mod.ts";

const CHUNK = 64 * 1024;
const ENC_CHUNK = CHUNK + 16;

function equal(actual: Uint8Array, expected: Uint8Array): void {
  if (
    actual.length !== expected.length ||
    actual.some((byte, index) => byte !== expected[index])
  ) throw new Error("byte arrays differ");
}

async function rejects(operation: () => Promise<unknown>): Promise<void> {
  try {
    await operation();
  } catch {
    return;
  }
  throw new Error("operation unexpectedly succeeded");
}

function splitHeader(file: Uint8Array): { header: Uint8Array; payload: Uint8Array } {
  const marker = new TextEncoder().encode("--- ");
  let index = -1;
  outer: for (let i = 0; i <= file.length - marker.length; i++) {
    for (let j = 0; j < marker.length; j++) {
      if (file[i + j] !== marker[j]) continue outer;
    }
    index = i;
    break;
  }
  if (index < 0) throw new Error("upstream file has no header MAC");
  let end = index;
  while (end < file.length && file[end] !== 10) end++;
  if (end === file.length) throw new Error("upstream file has truncated header");
  return { header: file.slice(0, end + 1), payload: file.slice(end + 1) };
}

function countedSource(bytes: Uint8Array): AgePayloadSource & {
  reads: Array<{ offset: number; length: number }>;
  bytesRead: number;
  mutate(offset: number): void;
} {
  const reads: Array<{ offset: number; length: number }> = [];
  return {
    size: bytes.length,
    reads,
    get bytesRead() {
      return reads.reduce((total, read) => total + read.length, 0);
    },
    mutate(offset) {
      bytes[offset] ^= 1;
    },
    async readAt(offset, length) {
      reads.push({ offset, length });
      return bytes.slice(offset, offset + length);
    },
  };
}

async function upstreamFile(
  identity: string,
  recipient: string,
  plaintext: Uint8Array,
) {
  const encrypter = new Encrypter();
  encrypter.addRecipient(recipient);
  const { header, payload } = splitHeader(
    await encrypter.encrypt(plaintext) as Uint8Array,
  );
  return { header, payload };
}

Deno.test("seek: small reads fetch only the final and addressed chunks of multi-MiB data", async () => {
  const identity = await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  const plaintext = new Uint8Array(3 * 1024 * 1024 + 17);
  plaintext.forEach((_, index) => plaintext[index] = index & 255);
  const { header, payload } = await upstreamFile(identity, recipient, plaintext);
  const source = countedSource(payload);
  const reader = await createAgeSeekReader(header, identity, source);

  // Opening authenticates final chunk plus the nonce, not the complete file.
  const openedBytes = source.bytesRead;
  if (openedBytes >= payload.length) throw new Error("open fetched the whole payload");
  equal(await reader.readAt(CHUNK + 5, 23), plaintext.slice(CHUNK + 5, CHUNK + 28));
  if (source.bytesRead - openedBytes >= payload.length) {
    throw new Error("small read fetched the whole payload");
  }
  if (!source.reads.every((read) => read.length <= ENC_CHUNK)) {
    throw new Error("source read exceeded a chunk-sized request");
  }
  await reader.verifyEntireFile();
  if (source.bytesRead <= openedBytes + ENC_CHUNK) {
    throw new Error("verifyEntireFile did not scan all STREAM chunks");
  }
  reader.dispose();
  await rejects(() => reader.readAt(0, 1));
});

Deno.test("seek: chunk boundaries, EOF clamping, empty files, and hybrid headers", async () => {
  const identity = await generateHybridIdentity();
  const recipient = await identityToRecipient(identity);
  const plaintext = new Uint8Array(CHUNK + 5);
  plaintext.fill(0xa5);
  const { header, payload } = await upstreamFile(identity, recipient, plaintext);
  const reader = await createAgeSeekReader(header, identity, countedSource(payload));
  equal(await reader.readAt(CHUNK - 2, 20), plaintext.slice(CHUNK - 2));
  equal(await reader.readAt(plaintext.length, 1), new Uint8Array());
  equal(await reader.readAt(plaintext.length - 2, 8), plaintext.slice(-2));
  equal(await reader.readAt(1, 0), new Uint8Array());
  await rejects(() => reader.readAt(plaintext.length + 1, 1));
  reader.dispose();

  const empty = await upstreamFile(identity, recipient, new Uint8Array());
  const emptyReader = await createAgeSeekReader(
    empty.header,
    identity,
    countedSource(empty.payload),
  );
  if (emptyReader.plaintextSize !== 0) throw new Error("empty plaintext length differs");
  equal(await emptyReader.readAt(0, 3), new Uint8Array());
  await emptyReader.verifyEntireFile();
  emptyReader.dispose();
});

Deno.test("seek: addressed and final chunk tampering and truncation fail", async () => {
  const identity = await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  const plaintext = new Uint8Array(2 * CHUNK + 3);
  const encrypted = await upstreamFile(identity, recipient, plaintext);

  const addressed = countedSource(encrypted.payload.slice());
  const reader = await createAgeSeekReader(encrypted.header, identity, addressed);
  addressed.mutate(16 + 5);
  await rejects(() => reader.readAt(5, 1));
  reader.dispose();

  const finalChunk = encrypted.payload.slice();
  finalChunk[finalChunk.length - 1] ^= 1;
  await rejects(() =>
    createAgeSeekReader(
      encrypted.header,
      identity,
      countedSource(finalChunk),
    )
  );
  await rejects(() =>
    createAgeSeekReader(
      encrypted.header,
      identity,
      countedSource(encrypted.payload.slice(0, -1)),
    )
  );
  const appendedHeader = new Uint8Array(encrypted.header.length + 2);
  appendedHeader.set(encrypted.header);
  appendedHeader.set([0x78, 0x0a], encrypted.header.length);
  await rejects(() =>
    createAgeSeekReader(
      appendedHeader,
      identity,
      countedSource(encrypted.payload),
    )
  );

  const middleTamper = countedSource(encrypted.payload.slice());
  const allChunksReader = await createAgeSeekReader(
    encrypted.header,
    identity,
    middleTamper,
  );
  middleTamper.mutate(16 + ENC_CHUNK + 9);
  await rejects(() => allChunksReader.verifyEntireFile());
  allChunksReader.dispose();
});

Deno.test("seek: output cap is distinct from source request cap", async () => {
  const identity = await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  const plaintext = new Uint8Array([1, 2, 3, 4, 5, 6]);
  const encrypted = await upstreamFile(identity, recipient, plaintext);
  const source = countedSource(encrypted.payload);
  const reader = await createAgeSeekReader(
    encrypted.header,
    identity,
    source,
    { maxReadBytes: 8, maxOutputBytes: 5 },
  );
  const readsBeforeRejectedRequest = source.reads.length;
  await rejects(() => reader.readAt(0, 6));
  if (source.reads.length !== readsBeforeRejectedRequest) {
    throw new Error("rejected oversized output performed source reads");
  }
  equal(await reader.readAt(0, 5), plaintext.slice(0, 5));
  equal(await reader.readAt(4, 99), plaintext.slice(4));
  reader.dispose();
});

Deno.test("seek: concurrent reads remain independent and disposal rejects pending reads", async () => {
  const identity = await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  const plaintext = new Uint8Array(CHUNK + 32);
  plaintext.forEach((_, index) => plaintext[index] = index & 255);
  const encrypted = await upstreamFile(identity, recipient, plaintext);
  const reader = await createAgeSeekReader(
    encrypted.header,
    identity,
    countedSource(encrypted.payload),
  );
  const [first, second] = await Promise.all([
    reader.readAt(7, 31),
    reader.readAt(CHUNK + 1, 20),
  ]);
  equal(first, plaintext.slice(7, 38));
  equal(second, plaintext.slice(CHUNK + 1, CHUNK + 21));
  reader.dispose();

  let releaseRead: ((value: Uint8Array) => void) | undefined;
  const delayedSource: AgePayloadSource = {
    size: encrypted.payload.length,
    async readAt(offset, length) {
      if (offset === 16) {
        return await new Promise<Uint8Array>((resolve) => {
          releaseRead = resolve;
        });
      }
      return encrypted.payload.slice(offset, offset + length);
    },
  };
  const pendingReader = await createAgeSeekReader(
    encrypted.header,
    identity,
    delayedSource,
  );
  const pending = pendingReader.readAt(0, 1);
  pendingReader.dispose();
  if (releaseRead === undefined) throw new Error("source read was not started");
  releaseRead(encrypted.payload.slice(16, 16 + ENC_CHUNK));
  await rejects(() => pending);
});

Deno.test("seek: combined API bounds header discovery and maps absolute payload offsets", async () => {
  const identity = await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  const plaintext = new Uint8Array(2 * CHUNK + 11);
  plaintext.forEach((_, index) => plaintext[index] = index & 255);
  const { header, payload } = await upstreamFile(identity, recipient, plaintext);
  const completeFile = new Uint8Array(header.length + payload.length);
  completeFile.set(header);
  completeFile.set(payload, header.length);
  const source = countedSource(completeFile);
  const reader = await openSeekableAge(
    source,
    identity,
    { maxReadBytes: 2048, maxOutputBytes: 128 },
  );
  if (source.reads[0].length > 2048) {
    throw new Error("header discovery exceeded the source request limit");
  }
  equal(await reader.readAt(CHUNK + 4, 17), plaintext.slice(CHUNK + 4, CHUNK + 21));
  if (source.bytesRead >= completeFile.length) {
    throw new Error("combined random access fetched the whole file");
  }
  if (
    !source.reads.some((read) =>
      read.offset === header.length + 16 + ENC_CHUNK
    )
  ) {
    throw new Error("combined reader mapped payload offset incorrectly");
  }
  reader.dispose();

  const invalid = countedSource(completeFile);
  await rejects(() =>
    openSeekableAge(invalid, identity, { maxReadBytes: 0 })
  );
  if (invalid.reads.length !== 0) {
    throw new Error("invalid limits caused source reads before validation");
  }

  const tooShortHeader = countedSource(completeFile);
  await rejects(() =>
    openSeekableAge(
      tooShortHeader,
      identity,
      { maxHeaderBytes: header.length - 1, maxReadBytes: 128 },
    )
  );
  if (tooShortHeader.bytesRead > header.length - 1) {
    throw new Error("header discovery read beyond its byte cap");
  }
});

Deno.test("seek: header discovery owns reused source buffers and snapshots limits", async () => {
  const identity = await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  const plaintext = new Uint8Array([11, 22, 33, 44, 55]);
  const { header, payload } = await upstreamFile(identity, recipient, plaintext);
  const completeFile = new Uint8Array(header.length + payload.length);
  completeFile.set(header);
  completeFile.set(payload, header.length);

  let startFirstRead!: () => void;
  let releaseFirstRead!: () => void;
  const firstReadStarted = new Promise<void>((resolve) => {
    startFirstRead = resolve;
  });
  const firstReadGate = new Promise<void>((resolve) => {
    releaseFirstRead = resolve;
  });
  const scratch = new Uint8Array(1);
  let firstRead = true;
  const source: AgePayloadSource = {
    size: completeFile.length,
    async readAt(offset, length) {
      if (length !== 1) throw new Error("test source expected one-byte reads");
      if (firstRead) {
        firstRead = false;
        startFirstRead();
        await firstReadGate;
      }
      scratch[0] = completeFile[offset];
      return scratch;
    },
  };
  const limits = { maxReadBytes: 1, maxOutputBytes: 64 };
  const pendingReader = openSeekableAge(source, identity, limits);
  await firstReadStarted;
  limits.maxReadBytes = 0;
  limits.maxOutputBytes = 0;
  releaseFirstRead();

  const reader = await pendingReader;
  equal(await reader.readAt(0, plaintext.length), plaintext);
  reader.dispose();
});
