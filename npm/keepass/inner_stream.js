import { ChaCha20StreamCipher, Salsa20StreamCipher, sha256Sync, sha512Sync, wipeBytes, } from "@neotales/crypto";
import { invalidArgument, unsupported } from "./errors.js";
const SALSA_NONCE = Uint8Array.of(0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a);
export class InnerRandomStream {
    disposed = false;
    cipher;
    id;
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
    transform(data) {
        if (this.disposed) {
            throw invalidArgument("inner random stream is disposed");
        }
        this.cipher.transform(data);
        return data;
    }
    dispose() {
        if (this.disposed) {
            return;
        }
        this.disposed = true;
        this.cipher.dispose();
    }
    [Symbol.dispose]() { this.dispose(); }
}
export function createInnerStream(id, key) {
    if (id !== 2 && id !== 3) {
        throw unsupported("unsupported KDBX inner random stream");
    }
    return new InnerRandomStream(id, key);
}
