# `@neotales/keepass`: bounded KDBX4 inspection and OTP helpers

This package reads only public outer-header metadata from KDBX4.0/4.1 bytes:
version, outer cipher, compression, and KDF identifier. Header parsing is capped
at 1 MiB (including the signature and version); this limit applies to the header
bytes consumed, not the total file size. The parser leaves any larger payload
after the header untouched and has no cryptographic dependency.

It does **not** create, save, authenticate, decrypt, validate payload blocks, or
round-trip KeePass databases. Parsed values are untrusted metadata and do not
establish password validity, file integrity, or safety. No keyring, credential
store, filesystem integration, or system integration is included. The separate
HOTP/TOTP helpers below compute and parse OTP values but do not read, write, or
authenticate KeePass databases.

## Deno

Save this as `inspect-kdbx.ts`, then run
`deno run --allow-read inspect-kdbx.ts ./example.kdbx`:

```ts
import { readKdbx4Header } from "jsr:@neotales/keepass";

const inputPath = Deno.args[0];
if (!inputPath) {
  throw new Error("Usage: deno run --allow-read inspect-kdbx.ts <database.kdbx>");
}
const inputBytes: Uint8Array = await Deno.readFile(inputPath);
const header = readKdbx4Header(inputBytes);
console.log(header.version, header.cipher, header.compression, header.kdf);
```

## npm

Save this as `inspect-kdbx.mjs`, install `@neotales/keepass`, then run
`node inspect-kdbx.mjs ./example.kdbx`:

```js
import { readFile } from "node:fs/promises";
import { readKdbx4Header } from "@neotales/keepass";

const inputPath = process.argv[2];
if (!inputPath) {
  throw new Error("Usage: node inspect-kdbx.mjs <database.kdbx>");
}
const inputBytes = new Uint8Array(await readFile(inputPath));
const header = readKdbx4Header(inputBytes);
console.log(header.version, header.cipher, header.compression, header.kdf);
```

Malformed or truncated input throws `KdbxHeaderError` with a stable `code`.
KDBX header tests construct synthetic bytes; no real database or credentials are
used. OTP tests use public RFC test vectors and synthetic inputs. The parser is
adapted from Neotales' MIT-licensed KDBX4 header-inspection implementation. The
applicable MIT notice is preserved in [LICENSE.md](./LICENSE.md).

## HOTP and TOTP

The package also exports standalone RFC 4226 HOTP and RFC 6238 TOTP helpers.
Callers provide raw secret bytes and, for TOTP, Unix time in milliseconds;
the library does not read the clock or provision, store, display, or verify
authenticator secrets. Base32 and strictly validated `otpauth://` URI
conversion are available through the same package entry point.

```ts
import { hotp, parseOtpUri, totp } from "@neotales/keepass";

async function codeAt(secret: Uint8Array, counter: bigint, timeMs: number) {
  return {
    hotp: await hotp(secret, counter),
    totp: await totp(secret, timeMs),
  };
}

function inspectEnrollment(otpauthUri: string) {
  return parseOtpUri(otpauthUri);
}
```

Options support SHA1, SHA256, or SHA512 and 6–8 digits; errors use the typed
`OtpError` with a stable code. Keep secret provisioning and secure storage in
the application.
