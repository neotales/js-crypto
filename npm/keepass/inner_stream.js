import { ChaCha20StreamCipher, Salsa20StreamCipher, sha256Sync, sha512Sync, wipeBytes, } from "@neotales/crypto";
import { invalidArgument, unsupported } from "./errors.js";
const SALSA_NONCE = Uint8Array.of(0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a);
/** Stateful KDBX inner stream for transforming protected values in document order. */
export class InnerRandomStream {
    disposed = false;
    cipher;
    /** Algorithm identifier selected for this stream. */
    id;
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
    constructor(id, protectedStreamKey) {
        if (protectedStreamKey.length === 0) {
            throw invalidArgument("a protected stream key is required");
        }
        if (id !== 2 && id !== 3) {
            throw unsupported("unsupported KDBX inner random stream");
        }
        this.id = id;
        if (id === 2) {
            const key = sha256Sync(protectedStreamKey);
            this.cipher = new Salsa20StreamCipher(key, SALSA_NONCE);
            wipeBytes(key);
            return;
        }
        const material = sha512Sync(protectedStreamKey);
        this.cipher = new ChaCha20StreamCipher(material.slice(0, 32), material.slice(32, 44));
        wipeBytes(material);
    }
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
    transform(data) {
        if (this.disposed) {
            throw invalidArgument("inner random stream is disposed");
        }
        this.cipher.transform(data);
        return data;
    }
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
    dispose() {
        if (this.disposed) {
            return;
        }
        this.disposed = true;
        this.cipher.dispose();
    }
    /**
     * Disposes the cipher through the explicit resource management protocol.
     *
     * @example
     * ```ts
     * import { InnerRandomStream } from "@neotales/keepass";
     * using stream = new InnerRandomStream(3, new Uint8Array([1]));
     * ```
     */
    [Symbol.dispose]() {
        this.dispose();
    }
}
export function createInnerStream(id, key) {
    if (id !== 2 && id !== 3) {
        throw unsupported("unsupported KDBX inner random stream");
    }
    return new InnerRandomStream(id, key);
}
