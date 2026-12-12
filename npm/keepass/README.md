# `@neotales/keepass`: KDBX4 header inspection and XML document model

The header reader reads public outer-header metadata from KDBX4.0/4.1 bytes:
version, outer cipher, compression, and KDF identifier. Header parsing is capped
at 1 MiB. The document-model surface depends on `@neotales/crypto@0.0.0-alpha.0`
for cryptographic primitives.

The package also exposes an in-memory KeePass database model and bounded XML
import/export (`importXml`, `exportXml`, `Database`). XML export is plaintext
KeePass XML, not an encrypted KDBX save. Unknown XML is retained only when
`preserveUnknown: true` is supplied; documents with unknown or duplicate
extensions are marked `canSaveLosslessly: false` and export fails closed.
Protected XML requires a supplied inner stream or the stream ID and key provided
in the XML import options. This package does **not** create or save encrypted
KDBX files, authenticate or decrypt KDBX payloads, or establish password
validity, file integrity, or safety. No keyring, credential source, filesystem
integration, or system integration is included.

## HOTP and TOTP

`hotp`, `totp`, Base32 secret encoding, and `otpauth://` URI helpers are
available from the package root. Secret bytes and the HOTP counter or TOTP
timestamp are explicit inputs; the API does not read a system clock or store
credentials. See [OTP.md](./OTP.md) for parameter bounds, examples, and error
behavior.

The separate, currently non-exported `framing/` integration surface can
authenticate serialized header and payload framing when supplied already-derived
key material; it does not authenticate passwords or decrypt payloads. Parsed
values are untrusted metadata and do not establish password validity, file
integrity, or safety.

## Deno

Save this as `inspect-kdbx.ts`, then run
`deno run --allow-read inspect-kdbx.ts ./example.kdbx`:

```ts
import { readKdbx4Header } from "jsr:@neotales/keepass";

const inputPath = Deno.args[0];
if (!inputPath) {
  throw new Error(
    "Usage: deno run --allow-read inspect-kdbx.ts <database.kdbx>",
  );
}
const inputBytes = await Deno.readFile(inputPath);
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
Tests construct synthetic KDBX4 headers in memory; no real database,
credentials, or fixtures are used. The parser is adapted from Neotales'
MIT-licensed KDBX4 header-inspection implementation. The applicable MIT notice
is preserved in [LICENSE.md](./LICENSE.md).

## Framing primitives (internal integration surface)

`framing/mod.ts` adds bounded in-memory KDBX4 framing primitives, without adding
exports to the package entry point. It parses/serializes outer header fields,
verifies authenticated header hash/HMAC, reads/writes indexed HMAC payload
blocks, handles inner headers/attachment records, and uses platform gzip
streams. HMAC functions take already-derived 64-byte HMAC base material; no
password, KDF, outer-cipher encryption/decryption, or XML work is performed. The
serializer accepts KDF VariantDictionary bytes as an opaque argument and
validates the completed outer header using this package's existing metadata
parser.

All data in framing tests is synthetic and constructed in memory. The framing
algorithms are adapted from the Neotales MIT-licensed KDBX implementation in the
archived crypto library (`hmac_blocks.ts`, `inner_header.ts`, `outer_header.ts`,
and `compression.ts`); the package MIT notice is in [LICENSE.md](./LICENSE.md).
No archived fixture or database content is used.
