import { malformed } from "../errors.ts";
import { bytesToBase64 } from "../primitives.ts";

const YEAR_ONE_UNIX_SECONDS = 62_135_596_800;
const rfc3339 =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/;

export interface ParsedXmlTime {
  seconds: number;
  encoding: "kdbx" | "rfc3339";
}

export function parseXmlTimestamp(value: string): ParsedXmlTime {
  const bytes = decodeBase64(value);
  if (bytes !== undefined) {
    if (bytes.length !== 8) {
      throw malformed("KDBX timestamp must contain eight bytes");
    }
    let raw = 0n;
    for (let index = 7; index >= 0; index--) {
      raw = (raw << 8n) | BigInt(bytes[index]);
    }
    const seconds = Number(BigInt.asIntN(64, raw));
    if (!Number.isSafeInteger(seconds)) {
      throw malformed("KDBX timestamp is outside the supported range");
    }
    return { seconds, encoding: "kdbx" };
  }
  return { seconds: parseRfc3339(value), encoding: "rfc3339" };
}

export function parseKdbxTimestamp(value: string): number {
  return parseXmlTimestamp(value).seconds;
}

export function toKeePassTimestamp(value: string): number {
  const parsed = parseXmlTimestamp(value);
  return parsed.encoding === "rfc3339"
    ? parsed.seconds + YEAR_ONE_UNIX_SECONDS
    : parsed.seconds;
}

export function parseRfc3339(value: string): number {
  const match = rfc3339.exec(value);
  if (match === null) {
    throw malformed("invalid KDBX XML timestamp");
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offset = match[8];
  if (
    year < 1 || month < 1 || month > 12 || day < 1 ||
    day > daysInMonth(year, month) || hour > 23 ||
    minute > 59 || second > 59
  ) {
    throw malformed("invalid KDBX XML timestamp");
  }
  if (
    offset !== "Z" &&
    (Number(offset.slice(1, 3)) > 23 || Number(offset.slice(4, 6)) > 59)
  ) {
    throw malformed("invalid KDBX XML timestamp offset");
  }
  const milliseconds = match[7] === undefined
    ? 0
    : Number(`0.${match[7]}`) * 1000;
  const base = Date.UTC(
    year,
    month - 1,
    day,
    hour,
    minute,
    second,
    Math.floor(milliseconds),
  );
  if (!Number.isFinite(base)) {
    throw malformed("invalid KDBX XML timestamp");
  }
  let timestamp = base / 1000;
  if (offset !== "Z") {
    const direction = offset[0] === "+" ? 1 : -1;
    timestamp -= direction *
      (Number(offset.slice(1, 3)) * 3600 + Number(offset.slice(4, 6)) * 60);
  }
  if (!Number.isSafeInteger(Math.floor(timestamp))) {
    throw malformed("invalid KDBX XML timestamp");
  }
  return Math.floor(timestamp);
}

export function formatKdbxTimestamp(seconds: number): string {
  if (!Number.isSafeInteger(seconds)) {
    throw malformed("KDBX timestamp must be a safe integer");
  }
  const value = BigInt.asUintN(64, BigInt(seconds));
  const bytes = new Uint8Array(8);
  let remaining = value;
  for (let index = 0; index < 8; index++) {
    bytes[index] = Number(remaining & 255n);
    remaining >>= 8n;
  }
  return bytesToBase64(bytes);
}

export function formatRfc3339Timestamp(seconds: number): string {
  if (!Number.isSafeInteger(seconds)) {
    throw malformed("timestamp must be a safe integer");
  }
  const date = new Date(seconds * 1000);
  if (!Number.isFinite(date.getTime())) {
    throw malformed("timestamp is outside the supported range");
  }
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function unixToKdbxSeconds(seconds: number): number {
  return seconds + YEAR_ONE_UNIX_SECONDS;
}

export function kdbxSecondsToUnix(seconds: number): number {
  return seconds - YEAR_ONE_UNIX_SECONDS;
}

function decodeBase64(value: string): Uint8Array | undefined {
  if (
    value.length === 0 || value.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(value)
  ) {
    return undefined;
  }
  try {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    return undefined;
  }
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) {
    return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28;
  }
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}
