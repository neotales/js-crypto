import { invalidArgument } from "./errors.ts";

export interface KeePassLimits {
  maxInputBytes: number;
  maxHeaderBytes: number;
  maxAesKdfRounds: number;
  maxArgon2MemoryKiB: number;
  maxArgon2Iterations: number;
  maxArgon2Lanes: number;
  maxDecompressedBytes: number;
  maxBlocks: number;
  maxBlockBytes: number;
  maxXmlChars: number;
  maxXmlDepth: number;
  maxBinaryBytes: number;
  maxBinaryRecords: number;
}

export const DEFAULT_LIMITS: Readonly<KeePassLimits> = Object.freeze({
  maxInputBytes: 64 * 1024 * 1024,
  maxHeaderBytes: 1024 * 1024,
  maxAesKdfRounds: 10_000_000,
  maxArgon2MemoryKiB: 64 * 1024,
  maxArgon2Iterations: 100,
  maxArgon2Lanes: 16,
  maxDecompressedBytes: 64 * 1024 * 1024,
  maxBlocks: 1 << 20,
  maxBlockBytes: 1024 * 1024,
  maxXmlChars: 64 * 1024 * 1024,
  maxXmlDepth: 256,
  maxBinaryBytes: 64 * 1024 * 1024,
  maxBinaryRecords: 1 << 20,
});

export function validateLimits(limits: KeePassLimits = DEFAULT_LIMITS): void {
  if (
    !Number.isSafeInteger(limits.maxInputBytes) || limits.maxInputBytes < 1 ||
    !Number.isSafeInteger(limits.maxHeaderBytes) ||
    limits.maxHeaderBytes < 12 ||
    !Number.isSafeInteger(limits.maxAesKdfRounds) ||
    limits.maxAesKdfRounds < 1 ||
    !Number.isSafeInteger(limits.maxArgon2MemoryKiB) ||
    limits.maxArgon2MemoryKiB < 1 ||
    !Number.isSafeInteger(limits.maxArgon2Iterations) ||
    limits.maxArgon2Iterations < 1 ||
    !Number.isSafeInteger(limits.maxArgon2Lanes) || limits.maxArgon2Lanes < 1 ||
    !Number.isSafeInteger(limits.maxDecompressedBytes) ||
    limits.maxDecompressedBytes < 1 ||
    !Number.isSafeInteger(limits.maxBlocks) || limits.maxBlocks < 1 ||
    !Number.isSafeInteger(limits.maxBlockBytes) || limits.maxBlockBytes < 32 ||
    !Number.isSafeInteger(limits.maxXmlChars) || limits.maxXmlChars < 1 ||
    !Number.isSafeInteger(limits.maxXmlDepth) || limits.maxXmlDepth < 1 ||
    !Number.isSafeInteger(limits.maxBinaryBytes) || limits.maxBinaryBytes < 1 ||
    !Number.isSafeInteger(limits.maxBinaryRecords) ||
    limits.maxBinaryRecords < 1
  ) {
    throw invalidArgument(
      "KDBX resource limits must be finite and primitive-safe",
    );
  }
}

export function resolveLimits(limits?: Partial<KeePassLimits>): KeePassLimits {
  const resolved = { ...DEFAULT_LIMITS, ...limits };
  validateLimits(resolved);
  return resolved;
}
