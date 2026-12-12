import { shamirCombine, shamirSplit } from "./shamir.ts";

Deno.test("Shamir preserves deterministic custom-provider output and call sizes", () => {
  const secret = Uint8Array.of(1, 2, 3);
  const calls: number[] = [];
  const shares = shamirSplit(secret, 2, 3, (length) => {
    calls.push(length);
    return new Uint8Array(length).fill(7);
  });
  const expected = [
    [6, 5, 4],
    [15, 12, 13],
    [8, 11, 10],
  ];
  if (JSON.stringify(calls) !== JSON.stringify([1, 1, 1])) {
    throw new Error("custom provider call lengths changed");
  }
  for (let index = 0; index < shares.length; index++) {
    if (
      JSON.stringify([...shares[index].value]) !==
        JSON.stringify(expected[index])
    ) {
      throw new Error("deterministic Shamir output changed");
    }
  }
  const threeOfFiveCalls: number[] = [];
  shamirSplit(secret, 3, 5, (length) => {
    threeOfFiveCalls.push(length);
    return new Uint8Array(length).fill(7);
  });
  if (
    threeOfFiveCalls.length !== secret.length ||
    threeOfFiveCalls.some((length) => length !== 2)
  ) {
    throw new Error("3-of-5 custom provider call sizes changed");
  }
});

Deno.test("Shamir wipes transferred provider buffers after copying", () => {
  const secret = Uint8Array.of(1, 2, 3);
  const returned: Uint8Array[] = [];
  shamirSplit(secret, 3, 5, (length) => {
    const noise = new Uint8Array(length).fill(7);
    returned.push(noise);
    return noise;
  });
  if (
    returned.length !== secret.length ||
    returned.some((noise) => noise.some(Boolean))
  ) {
    throw new Error("transferred provider buffers were not wiped");
  }
});

Deno.test("Shamir default entropy batches across the Web Crypto limit", () => {
  for (
    const [length, threshold, shareCount] of [
      [65_537, 2, 3],
      [32_769, 3, 5],
    ]
  ) {
    const secret = Uint8Array.from({ length }, (_, index) => index & 255);
    const shares = shamirSplit(secret, threshold, shareCount);
    const recovered = shamirCombine(shares.slice(0, threshold));
    if (recovered.some((byte, index) => byte !== secret[index])) {
      throw new Error(`default entropy chunking failed at ${length} bytes`);
    }
  }
});

Deno.test("Shamir supports 255 shares and reconstructs 2-of-3 and 3-of-5", () => {
  const secret = Uint8Array.of(0, 1, 0x7f, 0x80, 0xff);
  for (const [threshold, shareCount] of [[2, 3], [3, 5], [2, 255]]) {
    const shares = shamirSplit(secret, threshold, shareCount);
    const selected = threshold === 2
      ? [shares[0], shares[shareCount - 1]]
      : [shares[0], shares[2], shares[4]];
    const recovered = shamirCombine(selected);
    if (recovered.some((byte, index) => byte !== secret[index])) {
      throw new Error(
        `${threshold}-of-${shareCount} shares did not reconstruct`,
      );
    }
  }
});

Deno.test("Shamir provider failures preserve provider-owned and secret bytes", () => {
  const secret = Uint8Array.of(0xa1, 0xb2, 0xc3);
  const original = secret.slice();
  const providerBytes = new Uint8Array([0x17]);
  let calls = 0;
  let rejected = false;
  try {
    shamirSplit(secret, 2, 3, (length) => {
      if (length !== 1) throw new Error("unexpected provider request size");
      if (++calls === 2) throw new Error("synthetic provider failure");
      return providerBytes;
    });
  } catch (error) {
    rejected = error instanceof Error &&
      error.message === "synthetic provider failure";
  }
  if (!rejected || secret.some((byte, index) => byte !== original[index])) {
    throw new Error("provider failure mutated input or was not propagated");
  }
  if (providerBytes.some(Boolean)) {
    throw new Error("transferred provider bytes were not wiped before failure");
  }

  const invalidBytes = new Uint8Array([0x29, 0x30]);
  rejected = false;
  try {
    shamirSplit(secret, 2, 3, () => invalidBytes);
  } catch {
    rejected = true;
  }
  if (!rejected || secret.some((byte, index) => byte !== original[index])) {
    throw new Error("invalid provider output mutated input or was accepted");
  }
  if (!invalidBytes.some(Boolean)) {
    throw new Error("wrong-sized provider output was modified");
  }
});
