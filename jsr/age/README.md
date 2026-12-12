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
Plaintext byte and stream operations are limited to 64 MiB, ciphertext to 64
MiB + 32 KiB, headers to 1 MiB, lists to 64 identities/recipients, and scrypt
logN to 10–20 (default 18). Seek readers use the separate limits documented in
[SEEK.md](SEEK.md).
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
- `encryptForRecipient(plaintext, recipient)` and
  `decryptWithIdentity(ciphertext, identity)` use native X25519.
- `encryptWithPassphrase(plaintext, passphrase)` and
  `decryptWithPassphrase(ciphertext, passphrase)` use age's scrypt passphrase
  stanza.

Errors from invalid inputs, wrong identities/passphrases, or corrupted files are
propagated from the upstream implementation.

Additional API:

- `generateHybridKeyPair()` and `generateKeyPair()` generate native hybrid
  identities; `generateX25519KeyPair()` remains available for classical
  compatibility.
- `encryptForHybridRecipient()` requires a native hybrid recipient and never
  falls back to classical encryption.
- `encryptForSshRecipient(plaintext, publicKeyLine)` accepts an unadorned
  `ssh-ed25519` or `ssh-rsa` public-key line (not private keys or
  `authorized_keys` option prefixes).
- `createTaggedV2Recipient(recipient)` adapts a tagged-v2 public recipient for
  upstream `Encrypter` use. `encryptForRecipient()` and `encryptForRecipients()`
  also accept same-class tagged-v2 recipients.
- `encryptStream()` / `decryptStream()` expose bounded Web Stream operations;
  `encodeArmor()` / `decodeArmor()` handle age ASCII armor.
- `createAgeSeekReader()` opens a detached header plus payload source;
  `openSeekableAge()` discovers the header in a complete-file source. See
  [SEEK.md](SEEK.md) for authentication and source contracts.
