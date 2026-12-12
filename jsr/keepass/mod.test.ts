import { KdbxHeaderError, readKdbx4Header } from "./mod.ts";

function assertEquals(actual: unknown, expected: unknown): void {
  if (actual !== expected) {
    throw new Error(`Expected ${String(expected)}, got ${String(actual)}`);
  }
}

function assertThrows(
  action: () => unknown,
  code: KdbxHeaderError["code"],
  message: string,
): void {
  try {
    action();
  } catch (error) {
    if (
      error instanceof KdbxHeaderError && error.code === code &&
      error.message.toLowerCase().includes(message)
    ) return;
    throw new Error("Unexpected error from malformed KDBX header");
  }
  throw new Error("Expected malformed KDBX header to be rejected");
}

function u32(value: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
}

function field(id: number, value: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(id), u32(value.length), value);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(
    parts.reduce((sum, part) => sum + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function variantBytes(value: Uint8Array): Uint8Array {
  return concat(u32(value.length), value);
}

function syntheticHeader(): Uint8Array {
  const aesCipher = Uint8Array.of(
    0x31,
    0xc1,
    0xf2,
    0xe6,
    0xbf,
    0x71,
    0x43,
    0x50,
    0xbe,
    0x58,
    0x05,
    0x21,
    0x6a,
    0xfc,
    0x5a,
    0xff,
  );
  const aesKdfUuid = Uint8Array.of(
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
  const kdf = concat(
    Uint8Array.of(0, 1),
    Uint8Array.of(0x42),
    variantBytes(new TextEncoder().encode("$UUID")),
    variantBytes(aesKdfUuid),
    Uint8Array.of(0x42),
    variantBytes(new TextEncoder().encode("S")),
    variantBytes(new Uint8Array(32)),
    Uint8Array.of(0x05),
    variantBytes(new TextEncoder().encode("R")),
    variantBytes(u32(6000)),
    Uint8Array.of(0),
  );
  return concat(
    u32(0x9aa2d903),
    u32(0xb54bfb67),
    u32(0x00040001),
    field(2, aesCipher),
    field(3, u32(0)),
    field(4, new Uint8Array(32)),
    field(7, new Uint8Array(16)),
    field(11, kdf),
    field(0, Uint8Array.of(13, 10, 13, 10)),
  );
}

Deno.test("parses synthetic valid KDBX4.1 header cipher and AES-KDF", () => {
  const parsed = readKdbx4Header(syntheticHeader());
  assertEquals(parsed.version, "4.1");
  assertEquals(parsed.cipher, "aes-256-cbc");
  assertEquals(parsed.kdf, "aes-kdf");
  assertEquals(parsed.compression, "none");
});

Deno.test("rejects truncated synthetic KDBX4 header", () => {
  const valid = syntheticHeader();
  assertThrows(
    () => readKdbx4Header(valid.subarray(0, valid.length - 2)),
    "TRUNCATED_HEADER",
    "truncated",
  );
});

Deno.test("rejects short input as truncated", () => {
  assertThrows(
    () => readKdbx4Header(Uint8Array.of(3, 217, 162)),
    "TRUNCATED_HEADER",
    "truncated",
  );
});
