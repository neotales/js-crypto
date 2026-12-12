import {
  type Bytes,
  ChaCha20StreamCipher,
  Salsa20StreamCipher,
  sha256Sync,
  sha512Sync,
  wipeBytes,
} from "@neotales/crypto";
import { invalidArgument, unsupported } from "./errors.ts";

const SALSA_NONCE = Uint8Array.of(
  0xe8,
  0x30,
  0x09,
  0x4b,
  0x97,
  0x20,
  0x5d,
  0x2a,
);

export type InnerStreamId = 2 | 3;

type Stream = ChaCha20StreamCipher | Salsa20StreamCipher;

export class InnerRandomStream {
  private disposed = false;
  private readonly cipher: Stream;
  public readonly id: InnerStreamId;

  public constructor(id: number, protectedStreamKey: Uint8Array) {
    if (protectedStreamKey.length === 0) {
      throw invalidArgument("a protected stream key is required");
    }
    if (id !== 2 && id !== 3) {
      throw unsupported("unsupported KDBX inner random stream");
    }
    this.id = id as InnerStreamId;
    if (id === 2) {
      const key = sha256Sync(protectedStreamKey as unknown as Bytes);
      this.cipher = new Salsa20StreamCipher(
        key as unknown as Bytes,
        SALSA_NONCE as unknown as Bytes,
      );
      wipeBytes(key);
      return;
    }
    const material = sha512Sync(protectedStreamKey as unknown as Bytes);
    this.cipher = new ChaCha20StreamCipher(
      material.slice(0, 32) as unknown as Bytes,
      material.slice(32, 44) as unknown as Bytes,
    );
    wipeBytes(material);
  }

  public transform(data: Uint8Array): Uint8Array {
    if (this.disposed) {
      throw invalidArgument("inner random stream is disposed");
    }
    this.cipher.transform(data as unknown as Bytes);
    return data;
  }

  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.cipher.dispose();
  }
}

export function createInnerStream(
  id: number,
  key: Uint8Array,
): InnerRandomStream {
  if (id !== 2 && id !== 3) {
    throw unsupported("unsupported KDBX inner random stream");
  }
  return new InnerRandomStream(id, key);
}
