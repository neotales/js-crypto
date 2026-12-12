import { KdbxHeaderError, readKdbx4Header } from "./mod.ts";

function assertEquals(actual: unknown, expected: unknown): void {
  if (actual !== expected) {
    throw new Error(`Expected ${String(expected)}, got ${String(actual)}`);
  }
}

function assertThrows(
  action: () => unknown,
  code: KdbxHeaderError["code"],
): void {
  try {
    action();
  } catch (error) {
    if (error instanceof KdbxHeaderError && error.code === code) return;
    throw new Error("Unexpected error while parsing synthetic KDBX header");
  }
  throw new Error("Expected synthetic KDBX header to be rejected");
}

function u32(value: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(
    parts.reduce((size, part) => size + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function field(id: number, value: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(id), u32(value.length), value);
}

function variant(value: Uint8Array): Uint8Array {
  return concat(u32(value.length), value);
}

function header(key = new TextEncoder().encode("$UUID")): Uint8Array {
  const kdf = concat(
    Uint8Array.of(0, 1, 0x42),
    variant(key),
    variant(Uint8Array.of(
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
    )),
    Uint8Array.of(0),
  );
  return concat(
    u32(0x9aa2d903),
    u32(0xb54bfb67),
    u32(0x00040001),
    field(
      2,
      Uint8Array.of(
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
      ),
    ),
    field(3, u32(0)),
    field(4, new Uint8Array(32)),
    field(7, new Uint8Array(16)),
    field(11, kdf),
    field(0, Uint8Array.of(13, 10, 13, 10)),
  );
}

Deno.test("header reader accepts large payloads without including them in header bounds", () => {
  const headerBytes = header();
  const fileBytes = new Uint8Array(headerBytes.length + 2 * 1024 * 1024);
  fileBytes.set(headerBytes);
  const parsed = readKdbx4Header(fileBytes);
  assertEquals(parsed.bytesRead, headerBytes.length);
  assertEquals(parsed.kdf, "aes-kdf");
});

Deno.test("header reader reports malformed UTF-8 with a stable typed error", () => {
  assertThrows(
    () => readKdbx4Header(header(Uint8Array.of(0xff))),
    "INVALID_UTF8",
  );
});

Deno.test("header reader rejects header structures beyond the field bound", () => {
  const base = header();
  const terminator = field(0, Uint8Array.of(13, 10, 13, 10));
  const prefix = base.subarray(0, base.length - terminator.length);
  const extra = Array.from(
    { length: 60 },
    (_, index) => field(20 + index, new Uint8Array()),
  );
  assertThrows(
    () => readKdbx4Header(concat(prefix, ...extra, terminator)),
    "HEADER_LIMIT",
  );
});
