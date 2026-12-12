# `@neotales/keepass`: in-memory KeePass database operations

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
in the XML import options. High-level APIs open and save KDBX4 in memory using
an already-derived 32-byte composite key. They do not process passwords, read
files, or obtain credentials. No keyring or system integration is included.

## Open, edit, save

```ts
import { openDatabase, saveDatabase, KeePassError } from "jsr:@neotales/keepass";

const key = new Uint8Array(32); // Supply already-derived key material.
let opened: Awaited<ReturnType<typeof openDatabase>> | undefined;
try {
  opened = await openDatabase(inputBytes, key, { signal: abortController.signal });
  opened.database.root.entries[0].setTitle("Updated title");
  const output = await saveDatabase(opened.database, key, opened.settings);
  // Persist output using the caller's chosen I/O layer.
} catch (error) {
  if (error instanceof KeePassError && error.kind === "cancelled") {
    // Cancellation waits for any active, uninterruptible crypto step.
  }
  throw error;
} finally {
  opened?.database.dispose();
  key.fill(0);
}
```

`openDatabase` returns a caller-owned mutable database and a versioned,
nonsecret settings snapshot. Passing it to `saveDatabase` retains the KDBX
version, cipher, compression, KDF kind/cost and protected-stream identifier;
fresh salts, IVs and stream keys are generated for every save. Operations are
bounded and accept an `AbortSignal`; cancellation is cooperative, and failures
do not return partial output.

KDBX3 uses separate explicit opt-in functions:
`readLegacyDatabase(bytes, key, { allowLegacyKdbx3: true })` returns a database
and nonsecret settings, while `writeLegacyDatabase(database, key,
{ allowLegacyKdbx3: true, settings })` writes KDBX 3.1. Legacy CBC and
hashed-block checks are not cryptographic authentication; successful parsing
does not establish file integrity or password validity. Unknown state is
rejected rather than silently discarded.

### Editing the in-memory model

The model preserves explicit KeePass string fields as the serialization source
of truth. Use `Entry.setTitle`, `setUsername`, `setUrl`, `setNotes`, and
`setPassword` (or the corresponding projection property setters) to update both
the explicit field and its live projection. `Entry.setField` also immediately
refreshes the matching projection, so path lookup observes title changes without
a conversion or export step. Replacements retain the field's `protectedValue`
and `protectInMemory` flags. `overrideUrl` is a separate XML element and is not
an alias for the `URL` string field.

Password values passed to `setPassword` remain caller-owned; the entry retains
independent copies for its field and projection. `Entry.clone()` likewise owns
independent values. Removing or disposing an entry disposes its own values;
clones remain usable. History snapshots are independent entries and are not
rewritten when the live entry is edited.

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
