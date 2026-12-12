import {
  type LegacySaveOptions,
  readLegacyDocument,
  writeLegacyDocument,
} from "./document.ts";

function assertBytes(actual: Uint8Array, expected: Uint8Array): void {
  if (
    actual.length !== expected.length ||
    actual.some((value, index) => value !== expected[index])
  ) {
    throw new Error("Synthetic byte values differ.");
  }
}

const compositeKey = new Uint8Array(32).fill(0x11);
const options: LegacySaveOptions = {
  compositeKey,
  masterSeed: new Uint8Array(32).fill(0x22),
  transformSeed: new Uint8Array(32).fill(0x33),
  transformRounds: 3,
  iv: new Uint8Array(16).fill(0x44),
  innerStreamKey: new Uint8Array(32).fill(0x55),
  streamStartBytes: new Uint8Array(32).fill(0x66),
  innerStreamId: 2,
  compression: 0,
  blockBytes: 23,
};

Deno.test("explicit KDBX3.1 writer and reader round-trip synthetic XML and preserve inner parameters", async () => {
  const xml = new TextEncoder().encode(
    "<KeePassFile><Meta><HeaderHash></HeaderHash></Meta><Root><Group /></Root></KeePassFile>",
  );
  const bytes = await writeLegacyDocument(xml, {
    ...options,
    unknownHeaderFields: [{ id: 42, value: Uint8Array.of(2, 4, 8) }],
  });
  const document = await readLegacyDocument(bytes, compositeKey);
  const text = new TextDecoder().decode(document.xml);
  if (
    !/^<KeePassFile><Meta><HeaderHash>[A-Za-z0-9+/]{43}=<\/HeaderHash><\/Meta><Root><Group \/><\/Root><\/KeePassFile>$/
      .test(text)
  ) {
    throw new Error("HeaderHash binding or XML preservation failed.");
  }
  if (
    document.version !== "3.1" || document.innerStream.id !== 2 ||
    document.transformRounds !== 3n
  ) {
    throw new Error("KDBX3 metadata was not preserved.");
  }
  assertBytes(document.innerStream.key, options.innerStreamKey);
  assertBytes(document.innerStream.startBytes, options.streamStartBytes);
  if (document.unknownHeaderFields[0]?.id !== 42) {
    throw new Error("Unknown outer-header metadata was dropped.");
  }
  assertBytes(document.unknownHeaderFields[0].value, Uint8Array.of(2, 4, 8));
});

Deno.test("KDBX3.1 GZip document transport is bounded and round-trips synthetic XML bytes", async () => {
  const xml = new TextEncoder().encode(
    "<KeePassFile><Meta><HeaderHash></HeaderHash></Meta><Root><Group /></Root></KeePassFile>",
  );
  const bytes = await writeLegacyDocument(xml, { ...options, compression: 1 });
  const document = await readLegacyDocument(bytes, compositeKey);
  if (
    !new TextDecoder().decode(document.xml).includes("<Root><Group /></Root>")
  ) {
    throw new Error("Synthetic XML body was not preserved.");
  }
  if (document.compression !== 1) {
    throw new Error("Compression metadata was not preserved.");
  }
});

Deno.test("writer refuses XML without a HeaderHash and reads only with matching supplied bytes", async () => {
  const noHash = new TextEncoder().encode("<KeePassFile />");
  try {
    await writeLegacyDocument(noHash, options);
    throw new Error("Expected HeaderHash requirement.");
  } catch (error) {
    if (
      !(error instanceof Error) ||
      error.message !== "XML must contain a HeaderHash element."
    ) {
      throw error;
    }
  }
  const xml = new TextEncoder().encode(
    "<KeePassFile><Meta><HeaderHash></HeaderHash></Meta></KeePassFile>",
  );
  const bytes = await writeLegacyDocument(xml, options);
  let rejected = false;
  try {
    await readLegacyDocument(bytes, new Uint8Array(32).fill(0x99));
  } catch {
    // CBC is deliberately unauthenticated; wrong input may fail at padding,
    // stream marker, block checksum, or XML HeaderHash validation.
    rejected = true;
  }
  if (!rejected) {
    throw new Error(
      "Synthetic incorrect composite bytes unexpectedly decoded.",
    );
  }
});
