/** KDBX inner stream identifier: 2 for Salsa20 or 3 for ChaCha20. */
export type InnerStreamId = 2 | 3;
/** Stateful KDBX inner stream for transforming protected values in document order. */
export declare class InnerRandomStream {
    private disposed;
    private readonly cipher;
    /** Algorithm identifier selected for this stream. */
    readonly id: InnerStreamId;
    /**
     * Creates a stream from the protected stream key.
     *
     * @param id Algorithm identifier, 2 for Salsa20 or 3 for ChaCha20.
     * @param protectedStreamKey Nonempty protected stream key.
     * @throws {KeePassError} With `KEEPASS_INVALID` for an empty key or
     * `KEEPASS_UNSUPPORTED` for an unknown stream identifier.
     * @example
     * ```ts
     * import { InnerRandomStream } from "@neotales/keepass";
     * const stream = new InnerRandomStream(3, new Uint8Array([1]));
     * ```
     */
    constructor(id: number, protectedStreamKey: Uint8Array);
    /**
     * Transforms bytes in place and advances the stream.
     *
     * @param data Bytes to transform in place.
     * @returns The same byte array after transformation.
     * @throws {KeePassError} With `KEEPASS_INVALID` if the stream is disposed.
     * @example
     * ```ts
     * import { InnerRandomStream } from "@neotales/keepass";
     * const stream = new InnerRandomStream(3, new Uint8Array([1]));
     * stream.transform(new Uint8Array([42]));
     * ```
     */
    transform(data: Uint8Array): Uint8Array;
    /**
     * Disposes the cipher; repeated calls have no effect.
     *
     * @example
     * ```ts
     * import { InnerRandomStream } from "@neotales/keepass";
     * const stream = new InnerRandomStream(3, new Uint8Array([1]));
     * stream.dispose();
     * ```
     */
    dispose(): void;
    /**
     * Disposes the cipher through the explicit resource management protocol.
     *
     * @example
     * ```ts
     * import { InnerRandomStream } from "@neotales/keepass";
     * using stream = new InnerRandomStream(3, new Uint8Array([1]));
     * ```
     */
    [Symbol.dispose](): void;
}
export declare function createInnerStream(id: number, key: Uint8Array): InnerRandomStream;
