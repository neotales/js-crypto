# In-memory KDBX4 transport

`sealKdbx4` and `openKdbx4` operate only on caller-supplied byte arrays. XML
serialization and parsing stay at the caller boundary (for example, pass
`exportSemanticXml` output to `sealKdbx4`, then pass `openKdbx4`'s `xml` bytes
to `importXml`). No filesystem, credential, password, keyring, or vault access
is performed here.

The `compositeKey` is already-derived synthetic 32-byte material: this API does
not accept or process passwords. KDBX4 AES-KDF/AES-CBC and Argon2d/Argon2id with
AES-CBC/ChaCha20 are supported. Defaults match the Rust writer: AES-KDF,
AES-CBC, no compression, and 600,000 AES rounds. The KDF work ceiling is
10,000,000 AES rounds or 16,777,216 KiB-passes for Argon2. Document and block
processing are capped at 64 MiB by default.

Sealing uses Web Crypto randomness; caller-supplied random bytes are not
accepted. Each call obtains fresh seeds, IV/nonce, and inner-stream key. Opening
authenticates the outer header and every HMAC block before decrypting or
decompressing; unsupported KDFs and malformed data fail rather than downgrading.
Headers with unknown fields are rejected rather than rewritten lossily.

`openKdbx4` returns an opaque `innerStreamContext` without exposing its key.
Passing it back to `sealKdbx4` preserves protected-value stream continuity only
when XML bytes and protected-value order remain unchanged. Editing or
re-encoding protected values requires separate semantic glue to
decrypt/re-encrypt them under a new inner key.

Unit tests and the separate `test/interop/keepass-js` pipe harness use only
synthetic XML, fixed fixture markers, and synthetic composite bytes. The harness
cross-checks all six KDBX4 cipher/KDF combinations against the pinned Rust peer.
