# `@neotales/age`

Binary age v1 file encryption and decryption for passphrases, native X25519
identities, and SSH public recipients. The format implementation is delegated to
[`age-encryption@0.3.1`](https://github.com/FiloSottile/typage), pinned in
`deno.json`; the npm twin receives the same exact dependency pin during build.
SSH recipient cryptography uses the exact pinned Noble packages declared in the
manifests; age file framing is delegated to the pinned upstream library. This
package has not received an independent audit.

Inputs and outputs are `Uint8Array` binary data. The returned ciphertext is a
standard age file and interoperates with the age CLI. SSH Ed25519 and RSA public
recipient encryption is supported; SSH identity decryption, streaming, ASCII
armor, and post-quantum recipients are not. SSH recipients cannot be combined
with PQ/hybrid recipients through this API. Passphrase-based age encryption
permits offline guessing; use a strong, unique passphrase.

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

SSH encryption accepts an unadorned OpenSSH public-key line (`ssh-ed25519` or
`ssh-rsa`, base64 wire key, and optional comment). `authorized_keys` option
prefixes (for example, `from=` or `command=`) are rejected, not interpreted. No
private key is read:

```ts
import { encryptForSshRecipient } from "@neotales/age";

const ciphertext = await encryptForSshRecipient(
  new Uint8Array([0, 255]),
  "ssh-ed25519 BASE64_PUBLIC_KEY comment",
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
- `encryptForSshRecipient(plaintext, publicKeyLine)` encrypts to bounded
  `ssh-ed25519` or `ssh-rsa` public lines only. It does not parse private keys
  and cannot be mixed with PQ/hybrid recipients.

Errors from invalid inputs, wrong identities/passphrases, or corrupted files are
propagated from the upstream implementation.
