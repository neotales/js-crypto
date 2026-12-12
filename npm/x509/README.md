# `@neotales/x509`

Helpers for reading public X.509 certificate metadata, converting DER and PEM,
and hashing a certificate's DER encoding with SHA-256. Parsing and matching
digests do **not** verify a signature, validate a chain, check revocation, or
establish trust. Do not use this package as a trust decision.

## Deno

Save this as `inspect-certificate.ts`, then run
`deno run --allow-read inspect-certificate.ts ./certificate.pem`:

```ts
import { certificateSha256, parseCertificate } from "jsr:@neotales/x509";

const inputPath = Deno.args[0];
if (!inputPath) {
  throw new Error("Usage: deno run --allow-read inspect-certificate.ts <certificate.pem>");
}
const pemText = await Deno.readTextFile(inputPath);
const info = parseCertificate(pemText);
const digest = await certificateSha256(pemText);
console.log(info.subject, info.issuer, digest);
```

## npm

Save this as `inspect-certificate.mjs`, install `@neotales/x509`, then run
`node inspect-certificate.mjs ./certificate.pem`:

```js
import { readFile } from "node:fs/promises";
import {
  certificateSha256,
  certificateToDer,
  parseCertificate,
} from "@neotales/x509";

const inputPath = process.argv[2];
if (!inputPath) {
  throw new Error("Usage: node inspect-certificate.mjs <certificate.pem>");
}
const pemText = await readFile(inputPath, "utf8");
const info = parseCertificate(pemText);
const derBytes = certificateToDer(pemText);
const digest = await certificateSha256(derBytes);
console.log(info.subject, info.issuer, derBytes.length, digest);
```

The conversion helpers accept PEM text or DER bytes. The parser uses the pinned
`@peculiar/x509` package; SHA-256 is provided by Web Crypto.

Tests use inline, synthetic public certificate data and need no filesystem
permission or private key. They cover metadata reads, PEM/DER conversion,
subarray handling, hashing, and malformed inputs. This package does not validate
certificate trust.
