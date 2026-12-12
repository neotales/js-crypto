import {
  type Kdbx3Header,
  LegacyCodecError,
  readHashedBlocks,
  readKdbx3Header,
  readStreamStart,
  writeHashedBlocks,
  writeKdbx3Header,
} from "./codec.ts";

function assertEquals(actual: unknown, expected: unknown): void {
  if (actual instanceof Uint8Array && expected instanceof Uint8Array) {
    if (
      actual.length === expected.length &&
      actual.every((byte, i) => byte === expected[i])
    ) return;
  } else if (actual === expected) return;
  throw new Error("Values differ.");
}
async function assertRejects(
  action: () => unknown | Promise<unknown>,
  errorType: typeof LegacyCodecError,
): Promise<void> {
  try {
    await action();
  } catch (error) {
    if (error instanceof errorType) return;
    throw new Error("Unexpected error from invalid KDBX bytes.");
  }
  throw new Error("Expected invalid KDBX bytes to be rejected.");
}

const header: Kdbx3Header = {
  version: "3.1",
  cipher: Uint8Array.from({ length: 16 }, (_, i) => i),
  compression: 1,
  masterSeed: new Uint8Array(32).fill(1),
  transformSeed: new Uint8Array(32).fill(2),
  transformRounds: 0x1_0000_0001n,
  iv: new Uint8Array(16).fill(3),
  innerStreamKey: new Uint8Array(32).fill(4),
  streamStartBytes: new Uint8Array(32).fill(5),
  innerStreamId: 2,
  unknownFields: [],
  bytesRead: 0,
};

Deno.test("KDBX3 header parse/write preserves fields and canonical empty terminator", () => {
  const encoded = writeKdbx3Header({
    ...header,
    unknownFields: [{ id: 42, value: Uint8Array.of(9, 8, 7) }],
  });
  const parsed = readKdbx3Header(encoded);
  assertEquals(parsed.version, header.version);
  assertEquals(parsed.compression, header.compression);
  assertEquals(parsed.transformRounds, header.transformRounds);
  assertEquals(parsed.innerStreamId, 2);
  assertEquals(parsed.streamStartBytes, header.streamStartBytes);
  assertEquals(parsed.unknownFields[0].id, 42);
  assertEquals(parsed.unknownFields[0].value, Uint8Array.of(9, 8, 7));
  assertEquals(writeKdbx3Header(parsed), encoded);
  assertEquals(encoded.slice(-3), Uint8Array.of(0, 0, 0));
});

Deno.test("KDBX3 header accepts CRLF terminator and rejects malformed terminator/truncation", () => {
  const encoded = writeKdbx3Header(header);
  const withCrlf = new Uint8Array(encoded.length + 4);
  withCrlf.set(encoded.subarray(0, -3));
  withCrlf.set([0, 4, 0, 13, 10, 13, 10], encoded.length - 3);
  assertEquals(readKdbx3Header(withCrlf).version, "3.1");
  const bad = withCrlf.slice();
  bad[bad.length - 1] = 9;
  try {
    readKdbx3Header(bad);
    throw new Error("expected malformed terminator");
  } catch (error) {
    if (!(error instanceof LegacyCodecError)) throw error;
    assertEquals(error.code, "MALFORMED");
  }
  try {
    readKdbx3Header(encoded.slice(0, -1));
    throw new Error("expected truncation");
  } catch (error) {
    if (!(error instanceof LegacyCodecError)) throw error;
    assertEquals(error.code, "TRUNCATED");
  }
});

Deno.test("hashed blocks write/read synthetic payload and require terminal sequence", async () => {
  const payload = new TextEncoder().encode("synthetic XML marker");
  const framed = await writeHashedBlocks(payload, 5);
  assertEquals(await readHashedBlocks(framed), payload);
  const missingTerminator = framed.slice(0, -40);
  await assertRejects(
    () => readHashedBlocks(missingTerminator),
    LegacyCodecError,
  );
});

Deno.test("hashed block APIs snapshot inputs before async hashing", async () => {
  const input = Uint8Array.of(1, 2, 3, 4);
  const writing = writeHashedBlocks(input, 4);
  input.fill(9);
  const framed = await writing;
  assertEquals(await readHashedBlocks(framed), Uint8Array.of(1, 2, 3, 4));

  const source = await writeHashedBlocks(Uint8Array.of(5, 6, 7), 3);
  const reading = readHashedBlocks(source);
  source.fill(0, 40, 43);
  assertEquals(await reading, Uint8Array.of(5, 6, 7));
});

Deno.test("hashed block operations report deterministic cancellation across digest awaits", async () => {
  const controller = new AbortController();
  const pendingWrite = writeHashedBlocks(
    Uint8Array.of(1, 2, 3),
    3,
    {},
    controller.signal,
  );
  controller.abort();
  try {
    await pendingWrite;
    throw new Error("Expected cancelled block write.");
  } catch (error) {
    if (!(error instanceof LegacyCodecError) || error.code !== "CANCELLED") {
      throw error;
    }
  }

  const framed = await writeHashedBlocks(Uint8Array.of(4, 5, 6), 3);
  const readController = new AbortController();
  const pendingRead = readHashedBlocks(framed, {}, readController.signal);
  readController.abort();
  try {
    await pendingRead;
    throw new Error("Expected cancelled block read.");
  } catch (error) {
    if (!(error instanceof LegacyCodecError) || error.code !== "CANCELLED") {
      throw error;
    }
  }
});

Deno.test("hashed blocks reject sequence mismatch, checksum mismatch and signed negative size", async () => {
  const framed = await writeHashedBlocks(Uint8Array.of(8, 9), 2);
  const wrongIndex = framed.slice();
  wrongIndex[0] = 1;
  await assertRejects(() => readHashedBlocks(wrongIndex), LegacyCodecError);
  const wrongHash = framed.slice();
  wrongHash[4] ^= 1;
  await assertRejects(() => readHashedBlocks(wrongHash), LegacyCodecError);
  const negativeSize = framed.slice();
  negativeSize.fill(255, 36, 40);
  await assertRejects(() => readHashedBlocks(negativeSize), LegacyCodecError);
});

Deno.test("hashed blocks reject truncated payloads and enforce input and block caps", async () => {
  const framed = await writeHashedBlocks(Uint8Array.of(1, 2, 3), 3);
  await assertRejects(
    () => readHashedBlocks(framed.slice(0, 42)),
    LegacyCodecError,
  );
  await assertRejects(
    () => readHashedBlocks(framed, { maxInputBytes: 42 }),
    LegacyCodecError,
  );
  await assertRejects(
    () => readHashedBlocks(framed, { maxBlockBytes: 2 }),
    LegacyCodecError,
  );
});

Deno.test("hashed blocks enforce resource caps and stream start markers", async () => {
  const framed = await writeHashedBlocks(Uint8Array.of(1, 2, 3), 3);
  await assertRejects(
    () => readHashedBlocks(framed, { maxPayloadBytes: 2 }),
    LegacyCodecError,
  );
  const marker = new Uint8Array(32).fill(7);
  assertEquals(
    readStreamStart(new Uint8Array([...marker, 12]), marker),
    Uint8Array.of(12),
  );
  await assertRejects(
    async () => readStreamStart(new Uint8Array(31), marker),
    LegacyCodecError,
  );
  try {
    readStreamStart(new Uint8Array(32), new Uint8Array(32).fill(1));
    throw new Error("expected marker mismatch");
  } catch (error) {
    if (!(error instanceof LegacyCodecError)) throw error;
    assertEquals(error.code, "CHECKSUM");
  }
});
