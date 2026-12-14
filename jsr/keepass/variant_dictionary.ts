import { invalidArgument, malformed, unsupported } from "./errors.ts";
import { textDecoder, textEncoder } from "./primitives.ts";

export type VariantValue =
  | { type: 0x04; value: number }
  | { type: 0x05; value: bigint }
  | { type: 0x08; value: boolean }
  | { type: 0x0c; value: number }
  | { type: 0x0d; value: bigint }
  | { type: 0x18; value: string }
  | { type: 0x42; value: Uint8Array };

export interface VariantItem {
  readonly key: string;
  readonly value: VariantValue;
}

export class VariantDictionary {
  public readonly items: readonly VariantItem[];

  public constructor(items: Iterable<VariantItem> = []) {
    const output: VariantItem[] = [];
    const keys = new Set<string>();
    for (const item of items) {
      if (item.key.length === 0 || keys.has(item.key)) {
        throw malformed("variant dictionary contains a duplicate or empty key");
      }
      keys.add(item.key);
      output.push(copyItem(item));
    }
    this.items = output;
  }

  public get(key: string): VariantValue | undefined {
    const item = this.items.find((candidate) => candidate.key === key);
    return item === undefined ? undefined : copyValue(item.value);
  }

  public with(item: VariantItem): VariantDictionary {
    return new VariantDictionary([
      ...this.items.filter((candidate) => candidate.key !== item.key),
      item,
    ]);
  }

  public static read(
    data: Uint8Array,
    maxValueBytes = 1024 * 1024,
  ): VariantDictionary {
    if (data.length < 3 || data[0] !== 0 || data[1] !== 1) {
      throw malformed("invalid variant dictionary version");
    }
    const reader = new Reader(data, 2);
    const items: VariantItem[] = [];
    const keys = new Set<string>();
    while (true) {
      const type = reader.byte();
      if (type === 0) {
        if (reader.offset !== data.length) {
          throw malformed("data follows the variant dictionary terminator");
        }
        break;
      }
      const keyBytes = reader.value(maxValueBytes);
      let key: string;
      try {
        key = textDecoder.decode(keyBytes);
      } catch {
        throw malformed("variant dictionary key is not UTF-8");
      }
      if (key.length === 0 || keys.has(key)) {
        throw malformed("variant dictionary contains a duplicate or empty key");
      }
      keys.add(key);
      const value = reader.value(maxValueBytes);
      items.push({ key, value: decodeValue(type, value) });
    }
    return new VariantDictionary(items);
  }

  public write(): Uint8Array {
    const output = new Writer();
    output.raw(new Uint8Array([0, 1]));
    for (const item of this.items) {
      const encoded = encodeValue(item.value);
      output.byte(item.value.type);
      output.bytes(textEncoder.encode(item.key));
      output.bytes(encoded);
    }
    output.byte(0);
    return output.finish();
  }
}

class Reader {
  public offset: number;

  private readonly data: Uint8Array;
  public constructor(data: Uint8Array, offset: number) {
    this.data = data;
    this.offset = offset;
  }

  public byte(): number {
    if (this.offset >= this.data.length) {
      throw malformed("truncated variant dictionary");
    }
    return this.data[this.offset++];
  }

  public value(maximum: number): Uint8Array {
    if (this.offset + 4 > this.data.length) {
      throw malformed("truncated variant dictionary value");
    }
    const length = readInt32(this.data, this.offset);
    this.offset += 4;
    if (
      length < 0 || length > maximum || this.offset + length > this.data.length
    ) {
      throw malformed("invalid variant dictionary value length");
    }
    const value = Uint8Array.from(
      this.data.subarray(this.offset, this.offset + length),
    );
    this.offset += length;
    return value;
  }
}

class Writer {
  private readonly output: number[] = [];

  public byte(value: number): void {
    this.output.push(value);
  }

  public raw(value: Uint8Array): void {
    for (const byte of value) {
      this.output.push(byte);
    }
  }

  public bytes(value: Uint8Array): void {
    writeInt32(this.output, value.length);
    for (const byte of value) {
      this.output.push(byte);
    }
  }

  public finish(): Uint8Array {
    return new Uint8Array(this.output);
  }
}

function readInt32(data: Uint8Array, offset: number): number {
  let value = 0;
  for (let index = 3; index >= 0; index--) {
    value = value * 256 + data[offset + index];
  }
  return value | 0;
}

function writeInt32(output: number[], value: number): void {
  let remaining = value;
  for (let index = 0; index < 4; index++) {
    output.push(remaining & 255);
    remaining = Math.floor(remaining / 256);
  }
}

function decodeValue(type: number, data: Uint8Array): VariantValue {
  if (type === 0x04 && data.length === 4) {
    return { type, value: readUint32(data) };
  }
  if (type === 0x05 && data.length === 8) {
    return { type, value: readUint64(data) };
  }
  if (type === 0x08 && data.length === 1 && (data[0] === 0 || data[0] === 1)) {
    return { type, value: data[0] === 1 };
  }
  if (type === 0x0c && data.length === 4) {
    return { type, value: readInt32(data, 0) };
  }
  if (type === 0x0d && data.length === 8) {
    return {
      type,
      value: BigInt(readUint32(data.subarray(0, 4))) +
        (BigInt(readInt32(data, 4)) << 32n),
    };
  }
  if (type === 0x18) {
    try {
      return { type, value: textDecoder.decode(data) };
    } catch {
      throw malformed("variant string is not UTF-8");
    }
  }
  if (type === 0x42) {
    return { type, value: Uint8Array.from(data) };
  }
  if (
    type === 0x04 || type === 0x05 || type === 0x08 || type === 0x0c ||
    type === 0x0d ||
    type === 0x18
  ) {
    throw malformed("variant value has the wrong length");
  }
  throw unsupported("unsupported variant dictionary value type");
}

function encodeValue(value: VariantValue): Uint8Array {
  if (value.type === 0x04) {
    const output = new Uint8Array(4);
    writeUint32(output, value.value);
    return output;
  }
  if (value.type === 0x05) {
    const output = new Uint8Array(8);
    writeUint64(output, value.value);
    return output;
  }
  if (value.type === 0x08) {
    return new Uint8Array([value.value ? 1 : 0]);
  }
  if (value.type === 0x0c) {
    const output = new Uint8Array(4);
    writeUint32(output, value.value >>> 0);
    return output;
  }
  if (value.type === 0x0d) {
    const output = new Uint8Array(8);
    writeInt64(output, value.value);
    return output;
  }
  if (value.type === 0x18) {
    return textEncoder.encode(value.value);
  }
  return Uint8Array.from(value.value);
}

function readUint32(data: Uint8Array): number {
  return (data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)) >>> 0;
}

function readUint64(data: Uint8Array): bigint {
  let value = 0n;
  for (let index = 7; index >= 0; index--) {
    value = (value << 8n) | BigInt(data[index]);
  }
  return value;
}

function writeUint32(data: Uint8Array, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw invalidArgument("UInt32 variant is out of range");
  }
  for (let index = 0; index < 4; index++) {
    data[index] = (value >>> (index * 8)) & 255;
  }
}

function writeUint64(data: Uint8Array, value: bigint): void {
  if (value < 0n || value > 0xffffffffffffffffn) {
    throw invalidArgument("UInt64 variant is out of range");
  }
  let remaining = value;
  for (let index = 0; index < 8; index++) {
    data[index] = Number(remaining & 255n);
    remaining >>= 8n;
  }
}

function writeInt64(data: Uint8Array, value: bigint): void {
  if (value < -0x8000000000000000n || value > 0x7fffffffffffffffn) {
    throw invalidArgument("Int64 variant is out of range");
  }
  const unsigned = value < 0n ? value + 0x10000000000000000n : value;
  let remaining = unsigned;
  for (let index = 0; index < 8; index++) {
    data[index] = Number(remaining & 255n);
    remaining >>= 8n;
  }
}

function copyValue(value: VariantValue): VariantValue {
  if (value.type === 0x42) {
    return { type: value.type, value: Uint8Array.from(value.value) };
  }
  return value;
}

function copyItem(item: VariantItem): VariantItem {
  return { key: item.key, value: copyValue(item.value) };
}
