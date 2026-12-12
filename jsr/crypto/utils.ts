/** MIT-licensed Neotales byte helpers. */
export type Bytes = Uint8Array<ArrayBuffer>;

export function wipeBytes(...values: ({ fill(value: number): void } | undefined)[]): void {
  for (const value of values) {
    value?.fill(0);
  }
}

export function randomBytes(length: number): Bytes {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new RangeError("Random length is invalid.");
  }
  const result = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += 65536) {
    globalThis.crypto.getRandomValues(result.subarray(offset, Math.min(offset + 65536, length)));
  }
  return result;
}
