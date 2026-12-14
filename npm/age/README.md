# `@neotales/age`

Binary age v1 file encryption and decryption for passphrases, native X25519 and
hybrid identities, SSH public recipients, and tagged-v2 public recipients. File
framing and native recipient operations are delegated to
[`age-encryption@0.3.1`](https://github.com/FiloSottile/typage), pinned in
`deno.json`; the npm twin receives the same exact dependency pin during build.
SSH and tagged-v2 recipient cryptography uses exact-pinned Noble and HPKE
dependencies; this package has not received an independent audit.

Inputs and outputs are `Uint8Array` binary data. The returned ciphertext is a
standard age file and interoperates with the age CLI. The wrapper supports
bounded Web Streams, ASCII armor, and seekable random access. SSH Ed25519 and
RSA recipients are encryption-only. Tagged `age1tag…` and `age1tagpq…`
recipients write Rust-compatible v2 stanzas but do not support decryption.
Native hybrid recipients use ML-KEM-768 + X25519. Recipient classes cannot be
mixed; in particular SSH recipients are used through their dedicated API.
Byte-array plaintext operations remain limited to 64 MiB; their ciphertext
limit is 64 MiB + 32 KiB. Stream operations default to 64 MiB plaintext and
accept an explicit finite safe-integer `maxBytes` for larger streams. The
matching ciphertext budget is derived from that plaintext limit and includes
the 1 MiB header, STREAM nonce, and authenticated chunk tags. Headers remain
limited to 1 MiB and lists to 64 identities/recipients. Encryption accepts
scrypt logN 10–20 (default 18); decryption accepts existing scrypt headers with
logN 1–20, while rejecting factors above 20 to cap work. This read compatibility
retains positive lower work factors for existing files and does not lower the
encryption minimum. Seek readers use the separate limits documented in
[SEEK.md](SEEK.md).

The 64 MiB defaults, header limit, and scrypt policy are intentional resource
and work-factor restrictions introduced by this wrapper, and can reject inputs
that older versions passed to upstream unchanged. Larger native age streams
can migrate by setting `maxBytes` on both streaming operations; the byte-array
APIs remain capped and the scrypt policy is not configurable beyond its
documented range. For age profiles or operations this package does not support,
use the native `age` CLI directly rather than weakening these limits.
Passphrase-based age encryption permits offline guessing; use a strong, unique
passphrase.

## Deno

After publication:

```sh
deno add jsr:@neotales/age
```

```ts
import { decryptWithPassphrase, encryptWithPassphrase } from "@neotales/age";

const plaintext = new Uint8Array([0, 1, 255]);
const ciphertext = await encryptWithPassphrase(
  plaintext,
  "use a strong passphrase",
);
const restored = await decryptWithPassphrase(
  ciphertext,
  "use a strong passphrase",
);
```

The package manifest maps the exact npm dependency for Deno. The default
`deno test jsr/` suite does not invoke external programs and needs no OS
permissions. CLI interoperability is separately opt-in:

```sh
deno run --allow-run=age --allow-read --allow-write jsr/age/cli-interop.ts
```

That command requires the `age` CLI and uses temporary files containing only
generated test keys and bytes.

## npm and TypeScript

After publication, install and import the npm twin:

```sh
npm install @neotales/age
```

```ts
import {
  decryptWithIdentity,
  encryptForRecipient,
  generateX25519KeyPair,
} from "@neotales/age";

const { identity, recipient } = await generateX25519KeyPair();
const ciphertext = await encryptForRecipient(
  new Uint8Array([0, 255]),
  recipient,
);
const plaintext = await decryptWithIdentity(ciphertext, identity);
```

The npm twin declares `age-encryption@0.3.1` as a pinned runtime dependency and
ships generated JavaScript and TypeScript declarations. Its supported runtimes
follow upstream: Node.js 20+ (the currently resolved Noble dependencies declare
Node.js 20.19+), Deno, Bun, and recent browsers with Web Crypto support. In a
local checkout, `npm run build` generates the twin from this JSR source; do not
edit generated `npm/age` files by hand.

## API

- `generateX25519KeyPair()` generates and returns a private age identity and its
  public recipient string. Keep `identity` secret.
- `encryptForRecipient(plaintext, recipient)` accepts native X25519 or native
  hybrid recipients, plus tagged-v2 public recipients (`age1tag…` or
  `age1tagpq…`); all recipients in one call must have the same security class.
- `decryptWithIdentity(ciphertext, identity)` accepts native X25519 or native
  hybrid identities. Tagged-v2 recipients are encryption-only in this package.
- `encryptWithPassphrase(plaintext, passphrase)` and
  `decryptWithPassphrase(ciphertext, passphrase)` use age's scrypt passphrase
  stanza.

The wrapper raises `AgeError` with the stable codes `AGE_INVALID_INPUT`,
`AGE_UNSUPPORTED_CAPABILITY`, `AGE_ABORTED`, `AGE_IDENTITY`,
`AGE_RECIPIENT`, `AGE_UNSUPPORTED`, `AGE_FORMAT`, `AGE_IDENTITY_MISMATCH`,
`AGE_AUTH`, `AGE_DETACHED`, `AGE_LIMIT`, `AGE_RANDOM`, `AGE_INTERNAL`, and
`AGE_CLOSED` (the full `AgeErrorCode` union exported from the package). In
particular, invalid recipient classes and input limits can fail before
upstream is called. Single-recipient encryption accepts native X25519 and
hybrid recipients and tagged-v2 `age1tag…` / `age1tagpq…` recipients; SSH
public keys use the dedicated `encryptForSshRecipient()` API. Wrong
identities/passphrases and authenticated file failures are reported by
upstream and are not promised to have wrapper codes.

Unified vael:age-aligned APIs are also exported:

- `encrypt(recipients, plaintext, { signal, maxBytes, requirePostQuantum })`
  encrypts for one or more recipients (a single `ssh-ed25519 …`/`ssh-rsa …`
  line routes to the SSH implementation). `signal` and `maxBytes` are
  enforced on every path — single-recipient, multi-recipient, and SSH —
  not only on the array form.
- `decrypt(identities, ciphertext, { signal, maxBytes })` decrypts with one
  or more identities, with the same `signal`/`maxBytes` enforcement
  (ciphertexts that cannot fit `maxBytes` are rejected before decryption,
  and the exact plaintext length is checked after).
- `encryptWithPassphrase(plaintext, passphrase, { scryptLogN, signal, maxBytes })`
  and `decryptWithPassphrase(ciphertext, passphrase, { signal, maxBytes })`
  likewise enforce `signal`/`maxBytes`.
- `generateIdentity({ algorithm })` generates an `mlkem768x25519` hybrid
  identity by default, or `x25519` with `{ algorithm: "x25519" }`;
  `identityToRecipient(identity)` derives the recipient string.
- `inspect(ciphertext)` (alias `inspectAgeHeader`) synchronously reports
  the unauthenticated header stanza types and post-quantum status.
  `postQuantumStatus` is `"yes"` only when a hybrid stanza is present and
  no non-PQ, non-scrypt stanza is; a passphrase-only (`scrypt`) file
  reports `"no"` with `isPostQuantum: false`.

Additional API:

- `generateHybridKeyPair()` and `generateKeyPair()` generate native hybrid
  identities; `generateX25519KeyPair()` remains available for classical
  compatibility.
- `encryptForHybridRecipient()` requires a native hybrid recipient and never
  falls back to classical encryption.
- `encryptForSshRecipient(plaintext, publicKeyLine)` accepts an unadorned
  `ssh-ed25519` or `ssh-rsa` public-key line (not private keys or
  `authorized_keys` option prefixes).
- `encryptForRecipient()` and `encryptForRecipients()` also accept same-class
  tagged-v2 recipients (`age1tag…` / `age1tagpq…`); there is no exported
  tagged-recipient adapter — pass the recipient string directly.
- `encryptStream()` / `decryptStream()` expose bounded Web Stream operations;
  `encodeArmor()` / `decodeArmor()` handle age ASCII armor.
- `createAgeSeekReader()` opens a detached header plus payload source;
  `openSeekableAge()` discovers the header in a complete-file source. See
  [SEEK.md](SEEK.md) for authentication and source contracts.

### Migrating large native files to streams

The stream default remains 64 MiB. Set the same finite cap on both operations
when processing a larger file; output must be consumed through EOF to verify
the final authenticated chunk:

```ts
const maxBytes = 2 * 1024 * 1024 * 1024;
const encrypted = await encryptStream(plaintextSource, recipient, { maxBytes });
const decrypted = await decryptStream(encrypted, [identity], { maxBytes });
await decrypted.pipeTo(destination);
```

This does not change byte-array limits, header/scrypt policy, or add support for
other age profiles. `maxBytes` is snapshotted at call time and must be a
non-negative safe integer. The source remains streaming with backpressure; no
whole-file buffering is introduced.
