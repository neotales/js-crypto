import {
  type LegacySaveOptions,
  readLegacyDocument,
  writeLegacyDocument,
} from "./document.ts";
import { LegacyCodecError } from "./codec.ts";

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
  if (
    document.saveSettings.version !== "3.1" ||
    document.saveSettings.cipher !== "aes-256-cbc" ||
    document.saveSettings.compression !== 0 ||
    document.saveSettings.transformRounds !== 3 ||
    document.saveSettings.blockBytes !== options.blockBytes ||
    document.saveSettings.innerStreamId !== options.innerStreamId
  ) {
    throw new Error("Nonsecret conversion settings were incomplete.");
  }
  if (
    "masterSeed" in document.saveSettings ||
    "transformSeed" in document.saveSettings ||
    "iv" in document.saveSettings || "innerStreamKey" in document.saveSettings
  ) {
    throw new Error(
      "Secret or per-file random material leaked into save settings.",
    );
  }
  if (document.unknownHeaderFields[0]?.id !== 42) {
    throw new Error("Unknown outer-header metadata was dropped.");
  }
  assertBytes(document.unknownHeaderFields[0].value, Uint8Array.of(2, 4, 8));
  const rewritten = await writeLegacyDocument(document.xml, {
    ...document.saveSettings,
    compositeKey,
    masterSeed: new Uint8Array(32).fill(0x77),
    transformSeed: new Uint8Array(32).fill(0x78),
    iv: new Uint8Array(16).fill(0x79),
    innerStreamKey: document.innerStream.key,
    streamStartBytes: document.innerStream.startBytes,
    unknownHeaderFields: document.unknownHeaderFields,
  });
  const reopened = await readLegacyDocument(rewritten, compositeKey);
  assertBytes(reopened.innerStream.key, document.innerStream.key);
  assertBytes(reopened.unknownHeaderFields[0].value, Uint8Array.of(2, 4, 8));
});

Deno.test("legacy operations cancel with stable code and leave caller buffers unchanged", async () => {
  const xml = new TextEncoder().encode(
    "<KeePassFile><Meta><HeaderHash></HeaderHash></Meta></KeePassFile>",
  );
  const bytes = await writeLegacyDocument(xml, options);
  const callerXml = xml.slice();
  const callerComposite = compositeKey.slice();
  const callerMasterSeed = options.masterSeed.slice();

  const readController = new AbortController();
  const readPending = readLegacyDocument(
    bytes,
    compositeKey,
    {},
    readController.signal,
  );
  queueMicrotask(() => readController.abort());
  await expectCancelled(readPending);

  const writeController = new AbortController();
  const writePending = writeLegacyDocument(
    xml,
    options,
    {},
    writeController.signal,
  );
  writeController.abort();
  await expectCancelled(writePending);

  assertBytes(xml, callerXml);
  assertBytes(compositeKey, callerComposite);
  assertBytes(options.masterSeed, callerMasterSeed);
});

Deno.test("legacy early failures do not mutate caller-owned bytes", async () => {
  const invalidXml = new TextEncoder().encode("<KeePassFile />");
  const inputSnapshot = invalidXml.slice();
  const keySnapshot = compositeKey.slice();
  try {
    await writeLegacyDocument(invalidXml, options);
    throw new Error("Expected missing HeaderHash to fail.");
  } catch (error) {
    if (!(error instanceof LegacyCodecError) || error.code !== "MALFORMED") {
      throw error;
    }
  }
  assertBytes(invalidXml, inputSnapshot);
  assertBytes(compositeKey, keySnapshot);
  try {
    await writeLegacyDocument(
      new TextEncoder().encode(
        "<KeePassFile><Meta><HeaderHash></HeaderHash></Meta></KeePassFile>",
      ),
      { ...options, version: "3.0" } as unknown as LegacySaveOptions,
    );
    throw new Error("Expected explicit KDBX3.0 save mode to be refused.");
  } catch (error) {
    if (!(error instanceof LegacyCodecError) || error.code !== "UNSUPPORTED") {
      throw error;
    }
  }
  const invalidInput = Uint8Array.of(1, 2, 3);
  const invalidSnapshot = invalidInput.slice();
  try {
    await readLegacyDocument(invalidInput, compositeKey);
    throw new Error("Expected malformed KDBX bytes to fail.");
  } catch (error) {
    if (!(error instanceof LegacyCodecError)) throw error;
  }
  assertBytes(invalidInput, invalidSnapshot);
  assertBytes(compositeKey, keySnapshot);
});

async function expectCancelled(promise: Promise<unknown>): Promise<void> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof LegacyCodecError && error.code === "CANCELLED") return;
    throw error;
  }
  throw new Error("Expected operation cancellation.");
}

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

Deno.test("legacy document default AES-KDF limit accepts one million and refuses the next round", async () => {
  const xml = new TextEncoder().encode(
    "<KeePassFile><Meta><HeaderHash></HeaderHash></Meta><Root><Group /></Root></KeePassFile>",
  );
  const atDefault = await writeLegacyDocument(xml, {
    ...options,
    transformRounds: 1_000_000,
  });
  if (atDefault.length === 0) {
    throw new Error("KDBX3 document at the default AES-KDF limit was empty.");
  }
  try {
    await writeLegacyDocument(xml, {
      ...options,
      transformRounds: 1_000_001,
    });
    throw new Error("Expected AES-KDF rounds above the default limit to fail.");
  } catch (error) {
    if (!(error instanceof LegacyCodecError) || error.code !== "LIMIT") {
      throw error;
    }
  }
});
