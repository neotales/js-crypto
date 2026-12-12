# ChaCha20-Poly1305 interoperability

Run `vjs test/interop/aead/run.ts` from the repository root. The runner builds
the locked RustCrypto and .NET peers into caches beneath this directory, then
checks every directed cross-read between the public npm entry point,
RustCrypto's `chacha20poly1305`, and .NET's
`System.Security.Cryptography.ChaCha20Poly1305`.

Coverage includes the published RFC 8439 section 2.8.2 vector; deterministic
synthetic plaintext lengths 0, 1, 63, 64, 65, and 65537, each with empty and
non-empty AAD; and rejection of tampered ciphertext/tag input by all three
implementations. The synthetic key, nonce, messages, and AAD are test-only
values. The RFC vector is public. No user input, private fixture, real key
material, or secret is used.

This establishes primitive parity only. It does not test SSH, SSH packet
framing, key exchange, nonce sequencing, replay handling, or any SSH protocol
implementation.

Rust dependencies are pinned in `Cargo.lock`. Cargo and NuGet use local caches
under this directory; `dotnet` development-certificate generation is disabled.
The runner does not publish or write outside the repository.

The .NET peer targets .NET 11, matching the repository's current installed SDK
lane.
