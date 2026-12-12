# `@neotales/keepass`: bounded KDBX4 header inspection

This package reads only public outer-header metadata from KDBX4.0/4.1 bytes:
version, outer cipher, compression, and KDF identifier. Header parsing is capped
at 1 MiB (including the signature and version); this limit applies to the header
bytes consumed, not the total file size. The parser leaves any larger payload
after the header untouched and has no cryptographic dependency.

It does **not** create, save, authenticate, decrypt, validate payload blocks, or
round-trip KeePass databases. Parsed values are untrusted metadata and do not
establish password validity, file integrity, or safety. No keyring, credential
source, OTP, filesystem integration, or system integration is included.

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
Tests construct synthetic KDBX4 headers in memory; no real database, credentials,
or fixtures are used. The parser is adapted from Neotales' MIT-licensed KDBX4
header-inspection implementation. The applicable MIT notice is preserved in
[LICENSE.md](./LICENSE.md).
