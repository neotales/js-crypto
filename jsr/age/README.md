# `@neotales/age`

Age v1 encryption and decryption for passphrases, X25519, and native
ML-KEM-768 + X25519 hybrid identities. The format implementation is delegated to
[`age-encryption@0.3.1`](https://github.com/FiloSottile/typage), pinned in
`deno.json`; the npm twin receives the same exact dependency pin during build.
This package does not implement cryptographic primitives itself and has not
received an independent audit.

Inputs and outputs are `Uint8Array` binary data. The returned ciphertext is a
standard age file and interoperates with the age CLI. It supports multiple
recipients/identities, armor, and upstream Web Streams; SSH/plugin identities
and random-access readers are not exposed. Mixed classical and hybrid recipient
sets are rejected. Byte-array operations are limited to 64 MiB, lists to 64
identities/recipients, and scrypt logN to 10–20 (default 18).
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
- `generateHybridKeyPair()` generates an ML-KEM-768 + X25519 identity and never
  falls back to classical X25519.
- `encryptForRecipient(plaintext, recipient)` and
  `decryptWithIdentity(ciphertext, identity)` use native X25519.
- `encryptForRecipients` and `decryptWithIdentities` accept bounded lists.
- `encryptWithPassphrase(plaintext, passphrase, { scryptLogN })` and
  `decryptWithPassphrase(ciphertext, passphrase)` use age's scrypt passphrase
  stanza.
- `encodeArmor`/`decodeArmor` convert armor; `encryptStream`/`decryptStream`
  use Web ReadableStreams. Consume decrypted output through EOF to complete
  authentication; already-consumed plaintext cannot be rolled back.

Optional `signal` values are checked before and after byte operations, but
upstream cryptography is not interruptible. Invalid API arguments use
`AgeError` with a stable code; malformed input and wrong credentials may
propagate upstream errors. Passphrases permit offline guessing; use a strong,
unique passphrase.
