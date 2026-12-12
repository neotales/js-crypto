# `@neotales/crypto`

Cryptographic primitives and narrowly scoped .NET password-envelope
compatibility functions for Deno and npm consumers.

## ChaCha20, Salsa20, and authenticated encryption

`chacha20(key, nonce, input, counter?)` uses a 32-byte key, a 12-byte IETF nonce,
and an unsigned 32-bit block counter. `salsa20(key, nonce, input, counter?)`
uses a 16- or 32-byte key, an 8-byte nonce, and an integer counter up to
`Number.MAX_SAFE_INTEGER`. Each block is 64 bytes. Requests may not exceed the
remaining counter space, and output allocation is proportional to input size.

The stream ciphers are unauthenticated XOR primitives, not safe standalone
encryption formats. **Never reuse a nonce with the same key.** Prefer
ChaCha20-Poly1305 for new encryption, with appropriate framing and replay
controls. It uses a 32-byte key, a 12-byte nonce that must never repeat under
that key, and a 16-byte appended tag. Authentication failures throw. The
ChaCha20-Poly1305 implementation delegates to the pinned Noble cipher library;
JavaScript execution is not guaranteed constant-time.

```ts
import {
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
} from "@neotales/crypto";

const key = crypto.getRandomValues(new Uint8Array(32));
const nonce = crypto.getRandomValues(new Uint8Array(12));
const plaintext = new TextEncoder().encode("example message");
const ciphertextAndTag = chacha20Poly1305Encrypt(key, nonce, plaintext);
const opened = chacha20Poly1305Decrypt(key, nonce, ciphertextAndTag);
if (new TextDecoder().decode(opened) !== "example message") {
  throw new Error("Unexpected decrypted message");
}
```

This creates a fresh one-use key for the example. If you reuse a key in an
application, you must guarantee a unique nonce for every encryption under it.

## Shamir secret sharing

`shamirSplit` and `shamirCombine` operate on byte strings. Shares must come from
the same split and at least the original threshold are needed. The format does
not encode or authenticate the threshold, bind shares to a split, or detect
tampering. Use an authenticated transport or independent integrity mechanism;
the library does not provide a safe distribution or storage protocol.

```ts
import { shamirCombine, shamirSplit } from "@neotales/crypto";

const secret = new TextEncoder().encode("example secret");
const shares = shamirSplit(secret, 2, 3);
const recovered = shamirCombine(shares.slice(0, 2));
if (new TextDecoder().decode(recovered) !== "example secret") {
  throw new Error("Unexpected reconstructed secret");
}
```

## .NET password envelopes

`encryptDotNetAesGcm` and `decryptDotNetAesGcm` support only the current AES-GCM
profile: header values `1/32/32/4/12/16`, PBKDF2-HMAC-SHA-256 with 60,000
iterations, a 32-byte salt, a 12-byte nonce, and a 16-byte tag. The envelope
stores header, salt, nonce, tag, then ciphertext.

`encryptDotNetAes256CbcHmac` and `decryptDotNetAes256CbcHmac` support only the
current AES-256-CBC/HMAC-SHA-256 profile: header values `1/8/32/4/4`, PBKDF2-
HMAC-SHA-256 with 60,000 iterations, an 8-byte salt, a 16-byte IV, and
authenticated metadata. Passwords are bytes; encode .NET strings as UTF-8.
CBC metadata is limited to 1 MiB and envelope input/output to 64 MiB. Historical
layouts are rejected; there is no legacy fallback. Fresh salt and nonce/IV
values are generated internally with Web Crypto for each encryption.

```ts
import {
  decryptDotNetAesGcm,
  encryptDotNetAesGcm,
} from "@neotales/crypto";

const passwordBytes = new TextEncoder().encode("example password");
const plaintextBytes = new TextEncoder().encode("compatibility payload");
const envelope = await encryptDotNetAesGcm(passwordBytes, plaintextBytes);
const reopened = await decryptDotNetAesGcm(passwordBytes, envelope);
if (new TextDecoder().decode(reopened) !== "compatibility payload") {
  throw new Error("Unexpected decrypted payload");
}
```

These are compatibility envelopes, not password-storage recommendations or
general-purpose .NET serialization. Profile parameters are fixed, not
configurable. Malformed profiles, wrong passwords, and authentication failures
use a generic envelope error; Web Crypto failures use a backend error.

## KeePass primitives

The package also exports primitives used by the separate `@neotales/keepass`
package: SHA-1/256/512 HMACs, AES-KDF, Argon2d/id, AES-CBC, and stateful
ChaCha20/Salsa20 protected-value streams. `aesKdf` accepts 32-byte key and seed
inputs and 1–10,000,000 rounds. It returns SHA-256 of the transformed key,
does not mutate its inputs, and yields to the event loop every 2,048 rounds.
Even within the cap, the upper end can take a long time.

`argon2` and `argon2Async` default to Argon2id with 3 iterations, 65,536 KiB
(64 MiB), one lane, and a 32-byte result. Both cap time cost at 100 iterations,
memory at 65,536 KiB, parallelism at 16 lanes, and output at 64 bytes; memory
must be at least 8 KiB per lane and salt at least 8 bytes. `argon2` is
synchronous and may block its thread for the full derivation. Prefer
`argon2Async` in UI and event-loop code; it schedules work in slices of at most
about 10 ms.

AES-CBC uses PKCS#7 padding and provides no authentication. The KeePass
protected-value stream ciphers are also unauthenticated and are only for the
format-defined stream use. These functions are compatibility primitives, not
general-purpose encryption APIs. KDFs take caller-supplied costs; validate
untrusted KDBX cost fields against application limits before deriving.

## Runtime timing limitations

JavaScript engines, garbage collectors, JIT compilation, and scheduling provide
no constant-time guarantee. Shamir's GF(256) implementation uses data-dependent
table lookups. Do not rely on this package to resist local timing or cache
side-channel attacks. The implementations have not received an independent
security audit.

## Tests and source attribution

The Deno regression suite includes synthetic .NET envelope vectors cross-checked
against the corresponding Neotales .NET implementation. Passwords, plaintexts,
and metadata in those vectors are synthetic; no private key or customer data is
used. The ChaCha20, Salsa20, and Poly1305 tests also include published
specification vectors. KeePass primitive tests include published SHA/HMAC,
NIST AES-CBC, Argon2, and KeePass AES-KDF vectors, plus synthetic round trips.

The stream-cipher and Shamir code is adapted from Neotales MIT-licensed crypto
source. The envelope code is a compatibility port of Neotales .NET
implementation behavior. The MIT copyright and permission notice for this
package is in [LICENSE.md](./LICENSE.md).
