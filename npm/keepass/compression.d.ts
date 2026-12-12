export declare function readBoundedStream(source: ReadableStream<Uint8Array>, maximum: number, signal?: AbortSignal): Promise<Uint8Array>;
export declare function boundedGzipStream(source: ReadableStream<Uint8Array>, maximum: number, signal?: AbortSignal): ReadableStream<Uint8Array>;
export declare function decompressGzipBounded(input: Uint8Array, maximum: number, signal?: AbortSignal): Promise<Uint8Array>;
export declare function byteArrayStream(input: Uint8Array): ReadableStream<Uint8Array>;
