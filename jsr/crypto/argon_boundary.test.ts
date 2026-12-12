import { argon2, argon2Async } from "./kdbx_primitives.ts";

const password = new TextEncoder().encode("public synthetic password");
const salt = new TextEncoder().encode("public synthetic salt");

const vectors = [
  {
    variant: "argon2d" as const,
    memoryKiB: 512,
    expected: "a850777eee484bcf7355c31dfb6c21e6d2b9ce630895a47f9fa447d61f18a231",
  },
  {
    variant: "argon2id" as const,
    memoryKiB: 512,
    expected: "77c1bcb60bac4ac6147e49c1cb808533ecaa9a91ea0bad60e8f26a898eb330e4",
  },
  {
    variant: "argon2d" as const,
    memoryKiB: 516,
    expected: "dfd706dd1f8d97cc3fcd608997a0bec52f2e435254c3b3c591cb0613175388e7",
  },
  {
    variant: "argon2id" as const,
    memoryKiB: 516,
    expected: "15e412c414745cc34ea160db07a12dc794542ed692fc881e9688825c122e2e76",
  },
  {
    variant: "argon2d" as const,
    memoryKiB: 520,
    expected: "c67e7b2d3217c70a2a539e5f931efa0625cd26db836bdc820fcdc95dcbca54c2",
  },
  {
    variant: "argon2id" as const,
    memoryKiB: 520,
    expected: "f82501c00bd60738aca9aef2e0eca571dfb0c04bf765fe5e28067366e219d06d",
  },
  {
    variant: "argon2d" as const,
    memoryKiB: 1024,
    expected: "85d730a984d0e0dfbd6902baa102bc0c1134d4d5bfbca0ef4aec9d661036116f",
  },
  {
    variant: "argon2id" as const,
    memoryKiB: 1024,
    expected: "6c40abe87227518850ff244eab36322e9db3370e4b21f0b9e1e14411bb180b08",
  },
];

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

Deno.test("Argon2d and Argon2id match libargon2 vectors across segment address-block boundaries", async () => {
  for (const vector of vectors) {
    const options = {
      variant: vector.variant,
      iterations: 1,
      memoryKiB: vector.memoryKiB,
      parallelism: 1,
      tagLength: 32,
    };
    const context = `${vector.variant} with ${vector.memoryKiB} KiB`;
    if (toHex(argon2(password, salt, options)) !== vector.expected) {
      throw new Error(`Synchronous ${context} known-answer mismatch`);
    }
    if (toHex(await argon2Async(password, salt, options)) !== vector.expected) {
      throw new Error(`Asynchronous ${context} known-answer mismatch`);
    }
  }
});
