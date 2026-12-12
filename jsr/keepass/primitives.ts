import { invalidArgument, malformed } from "./errors.ts";

const textEncoder: TextEncoder = new TextEncoder();
const textDecoder: TextDecoder = new TextDecoder("utf-8", { fatal: true });

function bytesToBase64(bytes: Uint8Array): string {
  let output = "";
  for (const byte of bytes) {
    output += String.fromCharCode(byte);
  }
  return btoa(output);
}

function base64ToBytes(value: string): Uint8Array {
  try {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    throw malformed("invalid Base64 value");
  }
}

export class KeePassUuid {
  public static readonly ZERO: KeePassUuid = new KeePassUuid(
    new Uint8Array(16),
  );

  public readonly bytes: Uint8Array;

  public constructor(bytes: Uint8Array) {
    if (bytes.length !== 16) {
      throw invalidArgument("a KDBX UUID must contain 16 bytes");
    }
    this.bytes = Uint8Array.from(bytes);
  }

  public static fromBytes(bytes: Uint8Array): KeePassUuid {
    return new KeePassUuid(bytes);
  }

  public static fromBase64(value: string): KeePassUuid {
    const bytes = base64ToBytes(value);
    if (bytes.length !== 16) {
      throw malformed("a KDBX UUID must decode to 16 bytes");
    }
    return new KeePassUuid(bytes);
  }

  public toBase64(): string {
    return bytesToBase64(this.bytes);
  }
}

export class KeePassTimestamp {
  public static fromUnixSeconds(seconds: number): number {
    return seconds + 62_135_596_800;
  }

  public static toUnixSeconds(value: number): number {
    return value - 62_135_596_800;
  }

  public static encode(value: number): Uint8Array {
    if (!Number.isSafeInteger(value)) {
      throw invalidArgument("a KDBX timestamp must be an integer");
    }
    const output = new Uint8Array(8);
    let remaining = BigInt(value);
    for (let index = 0; index < 8; index++) {
      output[index] = Number(remaining & 255n);
      remaining >>= 8n;
    }
    return output;
  }

  public static decode(bytes: Uint8Array): number {
    if (bytes.length !== 8) {
      throw invalidArgument("a KDBX timestamp must contain 8 bytes");
    }
    let value = 0n;
    for (let index = 7; index >= 0; index--) {
      value = (value << 8n) | BigInt(bytes[index]);
    }
    return Number(value);
  }
}

export class KeePassColor {
  public readonly rgb: [number, number, number] | undefined;

  public constructor(rgb?: [number, number, number]) {
    this.rgb = rgb;
  }

  public static parse(value: string): KeePassColor {
    if (value.length === 0) {
      return new KeePassColor();
    }
    if (!/^#[0-9a-fA-F]{6}$/.test(value)) {
      throw malformed("color must be #RRGGBB");
    }
    return new KeePassColor([
      Number.parseInt(value.slice(1, 3), 16),
      Number.parseInt(value.slice(3, 5), 16),
      Number.parseInt(value.slice(5, 7), 16),
    ]);
  }

  public toString(): string {
    if (this.rgb === undefined) {
      return "";
    }
    return `#${
      this.rgb.map((value) => value.toString(16).padStart(2, "0").toUpperCase())
        .join("")
    }`;
  }
}

export function parseNullableBoolean(value: string): boolean | undefined {
  if (value === "True") {
    return true;
  }
  if (value === "False") {
    return false;
  }
  if (value === "null") {
    return undefined;
  }
  throw malformed("nullable Boolean must be True, False, or null");
}

export function formatNullableBoolean(value: boolean | undefined): string {
  if (value === true) {
    return "True";
  }
  if (value === false) {
    return "False";
  }
  return "null";
}

export function parseTags(value: string): string[] {
  if (value.length === 0) {
    return [];
  }
  const tags = value.split(";");
  if (tags.some((tag) => tag.length === 0)) {
    throw malformed("a KDBX tag must not be empty");
  }
  return tags;
}

export function formatTags(tags: readonly string[]): string {
  if (tags.some((tag) => tag.length === 0 || tag.includes(";"))) {
    throw invalidArgument(
      "a KDBX tag must not be empty or contain a semicolon",
    );
  }
  return tags.join(";");
}

export { base64ToBytes, bytesToBase64, textDecoder, textEncoder };
