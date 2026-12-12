export function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

export function equalBytes(actual: Uint8Array, expected: Uint8Array, message: string): void {
  assert(
    actual.length === expected.length &&
      actual.every((byte, index) => byte === expected[index]),
    message,
  );
}
