import {
  authenticateHeader,
  compressPayload,
  decompressPayload,
  extractOuterHeaderFields,
  FramingError,
  parseInnerHeader,
  parseOuterHeader,
  readHmacBlocks,
  serializeInnerHeader,
  serializeOuterHeader,
  verifyAuthenticatedHeader,
  writeHmacBlocks,
} from "./mod.ts";
function cat(...xs: Uint8Array[]) {
  const b = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let p = 0;
  for (const x of xs) {
    b.set(x, p);
    p += x.length;
  }
  return b;
}
class AliasingBuffer extends Uint8Array {
  override slice(start = 0, end = this.length): Uint8Array<ArrayBuffer> {
    return this.subarray(start, end) as Uint8Array<ArrayBuffer>;
  }
}
function u32(n: number) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}
function vb(b: Uint8Array) {
  return cat(u32(b.length), b);
}
function assertEquals(a: unknown, b: unknown) {
  if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error("Values differ");
}
async function assertRejects(fn: () => Promise<unknown>) {
  let failed = false;
  try {
    await fn();
  } catch {
    failed = true;
  }
  if (!failed) throw new Error("Expected rejection");
}
// Minimal valid AES-KDF dictionary, with UUID only; parser does not execute the KDF.
function dictionary() {
  const uuid = Uint8Array.of(
    0xc9,
    0xd9,
    0xf3,
    0x9a,
    0x62,
    0x8a,
    0x44,
    0x60,
    0xbf,
    0x74,
    0x0d,
    0x08,
    0xc1,
    0x8a,
    0x4f,
    0xea,
  );
  return cat(
    Uint8Array.of(0, 1, 0x42),
    vb(new TextEncoder().encode("$UUID")),
    vb(uuid),
    Uint8Array.of(0),
  );
}
Deno.test("outer header serialize and authenticate round-trip (synthetic bytes)", async () => {
  const bytes = serializeOuterHeader({
    version: "4.1",
    cipher: "aes-256-cbc",
    compression: "gzip",
    masterSeed: new Uint8Array(32),
    encryptionIv: new Uint8Array(16),
    kdfDictionary: dictionary(),
  });
  const key = new Uint8Array(64).fill(7);
  const framed = await authenticateHeader(bytes, key);
  // Rust `file.rs` consumes raw header, then 32-byte SHA-256, then 32-byte HMAC.
  assertEquals([...framed.subarray(0, bytes.length)], [...bytes]);
  assertEquals(
    [...framed.subarray(bytes.length, bytes.length + 32)],
    [
      ...new Uint8Array(
        await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource),
      ),
    ],
  );
  assertEquals(framed.length, bytes.length + 64);
  const result = await verifyAuthenticatedHeader(
    cat(framed, Uint8Array.of(0xaa, 0xbb)),
    key,
  );
  assertEquals(result.header.version, "4.1");
  assertEquals(result.header.compression, "gzip");
  const aliasFrame = new AliasingBuffer(framed);
  const pendingVerification = verifyAuthenticatedHeader(aliasFrame, key);
  aliasFrame.fill(0);
  assertEquals((await pendingVerification).header.version, "4.1");
  const bad = framed.slice();
  bad[0] ^= 1;
  await assertRejects(() => verifyAuthenticatedHeader(bad, key));
});
Deno.test("HMAC payload framing includes authenticated end marker and rejects tampering", async () => {
  const key = new Uint8Array(64).fill(8),
    payload = Uint8Array.of(1, 2, 3, 4, 5);
  const framed = await writeHmacBlocks(payload, key, { blockSize: 2 });
  assertEquals([...await readHmacBlocks(framed, key, { maxBytes: 100 })], [
    1,
    2,
    3,
    4,
    5,
  ]);
  const tampered = framed.slice();
  tampered[40] ^= 1;
  await assertRejects(() => readHmacBlocks(tampered, key));
  await assertRejects(() =>
    readHmacBlocks(framed.subarray(0, framed.length - 36), key)
  );
  await assertRejects(() => readHmacBlocks(framed, key, { maxBlockBytes: 1 }));
  await assertRejects(() =>
    writeHmacBlocks(payload, key, { blockSize: 2, maxBlockBytes: 1 })
  );
});
Deno.test("inner binary records and bounded gzip round-trip", async () => {
  const key = Uint8Array.of(1, 2), attachment = Uint8Array.of(3, 4);
  const encoded = serializeInnerHeader(3, key, [{
    data: attachment,
    protected: true,
  }]);
  assertEquals([...key], [1, 2]);
  assertEquals([...attachment], [3, 4]);
  assertEquals([...encoded], [
    1, 4, 0, 0, 0, 3, 0, 0, 0, 2, 2, 0, 0, 0, 1, 2,
    3, 3, 0, 0, 0, 1, 3, 4, 0, 0, 0, 0, 0,
  ]);
  const parsed = parseInnerHeader(encoded);
  assertEquals(parsed.streamId, 3);
  assertEquals(parsed.binaries[0].protected, true);
  assertEquals([...parsed.binaries[0].data], [3, 4]);
  const payload = new TextEncoder().encode("synthetic payload ".repeat(20));
  const zipped = await compressPayload(payload, "gzip");
  assertEquals(
    new TextDecoder().decode(await decompressPayload(zipped, "gzip", 1000)),
    new TextDecoder().decode(payload),
  );
  await assertRejects(() => decompressPayload(zipped, "gzip", 3));
});

Deno.test("gzip helpers cancel an active reader and preserve caller bytes", async () => {
  const input = new Uint8Array(1024 * 1024).fill(0x5a);
  const original = input.slice();
  const compressionController = new AbortController();
  const compression = compressPayload(
    input,
    "gzip",
    input.length + 1024,
    compressionController.signal,
  );
  compressionController.abort();
  await assertCancelled(compression);
  assertEquals(input, original);

  const zipped = await compressPayload(input, "gzip");
  const zippedBefore = zipped.slice();
  const decompressionController = new AbortController();
  const decompression = decompressPayload(
    zipped,
    "gzip",
    input.length + 1024,
    zipped.length,
    decompressionController.signal,
  );
  decompressionController.abort();
  await assertCancelled(decompression);
  assertEquals(input, original);
  assertEquals(zipped, zippedBefore);
});

Deno.test("gzip rejected chunks are wiped before post-read cancellation", async () => {
  const originalCompression = globalThis.CompressionStream;
  const originalDecompression = globalThis.DecompressionStream;
  const payload = new Uint8Array([1, 2, 3, 4]);
  const input = payload.slice();
  const compressedChunk = new Uint8Array([9, 8, 7]);
  const decompressedChunk = new Uint8Array([6, 5, 4]);
  let activeController: AbortController;

  const streamWith = (chunk: Uint8Array) => ({
    readable: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(chunk);
        controller.close();
        queueMicrotask(() => activeController.abort());
      },
    }),
    writable: new WritableStream<Uint8Array>(),
  });
  globalThis.CompressionStream = class {
    readonly readable = streamWith(compressedChunk).readable;
    readonly writable = streamWith(compressedChunk).writable;
    constructor(_format: string) {}
  } as unknown as typeof CompressionStream;
  globalThis.DecompressionStream = class {
    readonly readable = streamWith(decompressedChunk).readable;
    readonly writable = streamWith(decompressedChunk).writable;
    constructor(_format: string) {}
  } as unknown as typeof DecompressionStream;

  try {
    for (
      const [run, chunk] of [
        [
          (signal: AbortSignal) =>
            compressPayload(payload, "gzip", payload.length + 10, signal),
          compressedChunk,
        ],
        [
          (signal: AbortSignal) =>
            decompressPayload(payload, "gzip", payload.length + 10, payload.length, signal),
          decompressedChunk,
        ],
      ] as const
    ) {
      activeController = new AbortController();
      try {
        await run(activeController.signal);
        throw new Error("Expected post-read cancellation.");
      } catch (error) {
        if (!(error instanceof FramingError) || error.code !== "CANCELLED") {
          throw error;
        }
      }
      assertEquals(chunk, new Uint8Array(chunk.length));
      assertEquals(payload, input);
    }
  } finally {
    globalThis.CompressionStream = originalCompression;
    globalThis.DecompressionStream = originalDecompression;
  }
});

async function assertCancelled(promise: Promise<unknown>): Promise<void> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof FramingError && error.code === "CANCELLED") return;
    throw error;
  }
  throw new Error("Expected framing cancellation.");
}

Deno.test("matches an independent Rust-compatible KDBX HMAC block vector", async () => {
  const base = Uint8Array.from({ length: 64 }, (_, i) => i);
  const dataBlockTag = Uint8Array.from(
    "73e41cac1f4298cb153150f005d5601dd20045977b4f4c5586e488590aa55c00"
      .match(/../g)!.map((v) => parseInt(v, 16)),
  );
  const terminalTag = Uint8Array.from(
    "8ba6dea07ed761e19b34be2027ec6bed92620b9459b552cb4a63f54bdfebc5e6"
      .match(/../g)!.map((v) => parseInt(v, 16)),
  );
  const vector = cat(
    dataBlockTag,
    u32(3),
    new TextEncoder().encode("abc"),
    terminalTag,
    u32(0),
  );
  assertEquals([...await readHmacBlocks(vector, base)], [97, 98, 99]);
  assertEquals([
    ...await writeHmacBlocks(new TextEncoder().encode("abc"), base),
  ], [...vector]);
});

Deno.test("outer extraction returns copied KDF inputs and boundary, preserving unknown fields", () => {
  const header = serializeOuterHeader({
    version: "4.1",
    cipher: "aes-256-cbc",
    compression: "none",
    masterSeed: new Uint8Array(32).fill(4),
    encryptionIv: new Uint8Array(16).fill(5),
    kdfDictionary: dictionary(),
  });
  const unknown = cat(Uint8Array.of(42), u32(2), Uint8Array.of(8, 9));
  const extended = cat(
    header.subarray(0, header.length - 9),
    unknown,
    header.subarray(header.length - 9),
    Uint8Array.of(0xaa, 0xbb),
  );
  const parsed = extractOuterHeaderFields(extended);
  assertEquals(parsed.bytesRead, header.length + unknown.length);
  assertEquals([...parsed.masterSeed], new Array(32).fill(4));
  assertEquals(parsed.preservedFields.length, 1);
  assertEquals(parsed.preservedFields[0].id, 42);
  const rewritten = serializeOuterHeader({
    version: "4.1",
    cipher: "aes-256-cbc",
    compression: "none",
    masterSeed: parsed.masterSeed,
    encryptionIv: parsed.encryptionIv,
    kdfDictionary: parsed.kdfDictionary,
    preservedFields: parsed.preservedFields,
  });
  assertEquals([...extractOuterHeaderFields(rewritten).rawHeader], [
    ...parsed.rawHeader,
  ]);
  const lossyRewrite = serializeOuterHeader({
    version: "4.1",
    cipher: "aes-256-cbc",
    compression: "none",
    masterSeed: parsed.masterSeed,
    encryptionIv: parsed.encryptionIv,
    kdfDictionary: parsed.kdfDictionary,
  });
  assertEquals(
    extractOuterHeaderFields(lossyRewrite).preservedFields.length,
    0,
  );
  parsed.masterSeed.fill(0);
  assertEquals(header[header.length - 1], 10);
  const duplicate = cat(
    header.subarray(0, 12),
    header.subarray(12, header.length - 9),
    header.subarray(12, header.length - 9),
    header.subarray(header.length - 9),
  );
  let duplicateRejected = false;
  try {
    extractOuterHeaderFields(duplicate);
  } catch {
    duplicateRejected = true;
  }
  assertEquals(duplicateRejected, true);
  const nodeBuffer = new AliasingBuffer(extended);
  const bufferFields = extractOuterHeaderFields(nodeBuffer);
  nodeBuffer.fill(0);
  assertEquals(bufferFields.masterSeed[0], 4);
  assertEquals(bufferFields.rawHeader[0], 3);
});

Deno.test("inner reader matches Rust low-bit flag and consumed boundary; rejects unknown fields", () => {
  const value = serializeInnerHeader(2, Uint8Array.of(1), [{
    data: new Uint8Array(),
    protected: true,
  }]);
  const parsed = parseInnerHeader(cat(value, Uint8Array.of(99)));
  assertEquals(parsed.bytesRead, value.length);
  assertEquals(parsed.binaries[0].protected, true);
  assertEquals(parsed.binaries[0].data.length, 0);
  const unknown = cat(
    value.subarray(0, value.length - 5),
    Uint8Array.of(9, 0, 0, 0, 0),
    value.subarray(value.length - 5),
  );
  let rejected = false;
  try {
    parseInnerHeader(unknown);
  } catch {
    rejected = true;
  }
  assertEquals(rejected, true);
});

Deno.test("async operations snapshot caller buffers before awaiting WebCrypto or gzip", async () => {
  const base = new Uint8Array(64).fill(7);
  const input = Uint8Array.of(1, 2, 3);
  const pending = writeHmacBlocks(input, base);
  input.fill(9);
  base.fill(0);
  const framed = await pending;
  assertEquals([...await readHmacBlocks(framed, new Uint8Array(64).fill(7))], [
    1,
    2,
    3,
  ]);
  const framedAlias = new AliasingBuffer(framed);
  const readPending = readHmacBlocks(framedAlias, new Uint8Array(64).fill(7));
  framedAlias.fill(0);
  assertEquals([...await readPending], [1, 2, 3]);
  const gzipInput = new TextEncoder().encode("before mutation");
  const compressed = compressPayload(gzipInput, "gzip");
  gzipInput.fill(0);
  assertEquals(
    new TextDecoder().decode(await decompressPayload(await compressed, "gzip")),
    "before mutation",
  );
});

Deno.test("bounds fail before Buffer-like input copies and inner limits agree", async () => {
  const overLimit = new AliasingBuffer(new Uint8Array(32));
  let aliasSliceUsed = false;
  // The subclass's slice aliases, so reaching it would violate the copy contract.
  const aliasedSlice = overLimit.slice;
  overLimit.slice = function (
    this: AliasingBuffer,
    start = 0,
    end = this.length,
  ): Uint8Array<ArrayBuffer> {
    aliasSliceUsed = true;
    return aliasedSlice.call(this, start, end);
  };
  let inputLimitError: unknown;
  try {
    await decompressPayload(overLimit, "gzip", 64, 8);
  } catch (error) {
    inputLimitError = error;
  }
  assertEquals(inputLimitError instanceof FramingError, true);
  assertEquals((inputLimitError as FramingError).code, "LIMIT");
  assertEquals(aliasSliceUsed, false);

  let streamKeyRejected = false;
  try {
    serializeInnerHeader(2, new Uint8Array(2), [], 1024, 4, 1);
  } catch (error) {
    streamKeyRejected = error instanceof FramingError &&
      error.code === "LIMIT";
  }
  assertEquals(streamKeyRejected, true);
  let streamIdRejected = false;
  try {
    serializeInnerHeader(4 as 2, Uint8Array.of(1));
  } catch (error) {
    streamIdRejected = error instanceof FramingError &&
      error.code === "UNSUPPORTED";
  }
  assertEquals(streamIdRejected, true);
  const valid = serializeInnerHeader(2, Uint8Array.of(1));
  let parseLimitRejected = false;
  try {
    parseInnerHeader(valid, 1024, 4, 1);
  } catch (error) {
    parseLimitRejected = error instanceof FramingError &&
      error.code === "LIMIT";
  }
  assertEquals(parseLimitRejected, true);
  let outputLimitRejected = false;
  try {
    serializeInnerHeader(2, Uint8Array.of(1), [], valid.length - 1);
  } catch (error) {
    outputLimitRejected = error instanceof FramingError &&
      error.code === "LIMIT";
  }
  assertEquals(outputLimitRejected, true);
});

Deno.test("many permitted tiny HMAC blocks concatenate without argument spreading", async () => {
  const blockCount = 43_000;
  const framed = await writeHmacBlocks(
    new Uint8Array(blockCount),
    new Uint8Array(64),
    { blockSize: 1, maxBlocks: blockCount, maxBytes: blockCount },
  );
  assertEquals(framed.length, blockCount * 37 + 36);
});

Deno.test("outer header failures are typed and preserve the parser cause", () => {
  let caught: unknown;
  try {
    parseOuterHeader(new Uint8Array(12));
  } catch (error) {
    caught = error;
  }
  assertEquals(caught instanceof FramingError, true);
  assertEquals((caught as FramingError).code, "MALFORMED");
  assertEquals((caught as FramingError).cause instanceof Error, true);
});

Deno.test("gzip decoding errors retain their cause", async () => {
  let caught: unknown;
  try {
    await decompressPayload(Uint8Array.of(1, 2, 3), "gzip");
  } catch (error) {
    caught = error;
  }
  assertEquals(caught instanceof FramingError, true);
  assertEquals((caught as FramingError).code, "MALFORMED");
  assertEquals((caught as FramingError).cause instanceof Error, true);
});
