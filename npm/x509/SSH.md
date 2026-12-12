# X.509 public certificates in SSH wire formats

`ssh_wire.ts` serializes public certificate material only. It does not open
connections, authenticate a peer, verify certificate trust or chain signatures,
check revocation, or construct signatures. Supported certificate public-key
algorithms are RSA, ECDSA P-256, and Ed25519 (Ed25519 uses the repository's
`x509v3-ssh-ed25519` extension, not an algorithm registered by RFC 6187).

## Rust-compatible legacy framing

`certificateToLegacySshWire` and `certificateFromLegacySshWire` match the
two-field format in the pinned Rust `src/ssh.rs`:

```text
string key-type
string complete-DER-certificate
```

`certificateToAuthorizedKey` emits `key-type SP standard-base64(wire)` with
neither comment nor line ending. The parser accepts surrounding whitespace
and an optional trailing comment. The algorithm label is checked against the
certificate SubjectPublicKeyInfo. This legacy frame does **not** represent a
certificate chain or OCSP responses.

## RFC 6187 framing

`certificateChainToRfc6187Wire` and `certificateChainFromRfc6187Wire` use the
separate RFC 6187 structure:

```text
string key-type
uint32 certificate-count
string certificate[certificate-count]
uint32 ocsp-response-count
string ocsp-response[ocsp-response-count]
```

Every string length and count is unsigned big-endian. Entries are retained
byte-for-byte. The first certificate's key type must match the declared type;
the codec does not claim that later certificates certify earlier ones and does
not parse or validate OCSP response DER. RFC 6187 requires at least one
certificate and no more OCSP responses than certificates.

For resource bounds, each DER certificate and OCSP response is limited to
16 MiB, and each collection to 64 entries. Decoders reject truncated data,
unsupported algorithm labels, invalid counts, or trailing bytes. These
conversion routines perform no filesystem or network operations.
