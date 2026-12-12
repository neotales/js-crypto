# Seekable age v1 files

Use `openSeekableAge(source, identity, limits?)` with one source over a complete
binary age v1 file. It discovers the textual header including its MAC, then maps
payload requests to absolute offsets after that header. Discovery reads no more
than `maxHeaderBytes` (default 1 MiB) in requests bounded by `maxReadBytes`
(default one STREAM chunk), and never buffers the complete file.

For an already-separated header and payload, use
`createAgeSeekReader(header, identity, payloadSource, limits?)`; its source begins
with the 16-byte STREAM nonce. Both source forms require fixed `size` and
offset-based exact reads. `maxCiphertextBytes` defaults to 1 GiB and includes
the nonce. `maxOutputBytes` independently caps plaintext returned by one
`readAt` (default 1 MiB). Oversized returned ranges reject before payload reads;
requests that extend past EOF are clamped.

Example:

```ts
import {
  encryptForRecipient,
  generateX25519KeyPair,
  openSeekableAge,
} from "@neotales/age";

const { identity, recipient } = await generateX25519KeyPair();
const ciphertext = await encryptForRecipient(
  new Uint8Array([1, 2, 3, 4]),
  recipient,
);
const fileSource = {
  size: ciphertext.length,
  async readAt(offset: number, length: number): Promise<Uint8Array> {
    return ciphertext.slice(offset, offset + length);
  },
};
const reader = await openSeekableAge(
  fileSource,
  identity,
);
try {
  const bytes = await reader.readAt(1, 2);
  // Consume the authenticated slice.
} finally {
  reader.dispose();
}
```

Limits are validated before header allocation, discovery, or parsing. The
detached-header API snapshots the supplied header before asynchronous
authentication. Returned plaintext is copied into a fresh result buffer and
does not alias its cache or source.

## Authentication semantics

Opening delegates header parsing, identity unwrap, and header-HMAC verification
to `Decrypter.decryptHeader` from the exact `age-encryption@0.3.1` dependency.
It derives the STREAM key and reads/authenticates the final chunk. The
`AgeSeekReader` then provides two distinct guarantees:

- `readAt(offset, length)` reads and authenticates only the requested STREAM
  chunk(s), in addition to the final chunk authenticated at open. It clamps a
  request at EOF, returns empty for zero length or offset exactly at EOF, and
  rejects offsets beyond EOF. It does not authenticate unrelated chunks, so
  tampering, replacement, deletion, or reordering in unread chunks is not
  detected by this operation.
- `verifyEntireFile()` scans and authenticates every STREAM chunk. This is the
  whole-payload integrity check; it still does not prove that the bytes came
  from a particular sender or that the source is the intended file.

Call `dispose()` when finished. It zeroes the retained derived-key bytes and
cached plaintext and makes future operations fail. The unwrapped file key is
zeroed immediately after STREAM key derivation. JavaScript does not promise
constant-time execution or comprehensive erasure of garbage-collected copies.
Concurrent reads are supported; plaintext chunks are copied before cache reuse,
so overlapping reads do not share mutable plaintext buffers. Disposal aborts the
optional `AbortSignal` passed to source reads. Pending operations reject and
discard partial output; a source that ignores cancellation may complete its
current read, but its result is discarded. Plaintext buffers returned before
disposal are caller-owned and cannot be revoked.

## Crypto dependencies and implementation boundary

No cipher, MAC, or KDF primitive is implemented here. The detached header and
file-key unwrap use pinned `age-encryption@0.3.1`. STREAM uses the exact-pinned
maintained Noble packages `@noble/ciphers@2.5.0` (`chacha20poly1305`) and
`@noble/hashes@2.5.0` (`hkdf`, `sha256`), explicitly mapped in the isolated age
package manifest. STREAM framing is limited to chunk indexing, nonce selection,
and checked offset mapping; the AEAD and HKDF are library implementations.

As in the pinned upstream STREAM implementation, chunks are 64 KiB plaintext
plus a 16-byte tag; the final-chunk flag is authenticated in the nonce. Tests
use independent upstream-generated synthetic X25519 and hybrid files,
multi-MiB source-read counters, boundaries, empty data, corruption, and
truncation. The code and dependencies have not received an independent audit.
