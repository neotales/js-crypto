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
    maxArgon2WorkKibPasses: number;
    maxEntries: number;
}
export declare const DEFAULT_LIMITS: Readonly<KeePassLimits>;
export declare function validateLimits(limits?: KeePassLimits): void;
export declare function resolveLimits(limits?: Partial<KeePassLimits>): KeePassLimits;
