# `@neotales/x509`

For PEM and DER work without loading the certificate API, import the focused
entry directly:

```ts
import { decodePem, validateDer } from "jsr:@neotales/x509/pem";

const block = decodePem(pemText); // bounded to 1 MiB by default
const der = validateDer(block.der);
```

In npm packages use `@neotales/x509/pem` with the same named exports. PEM
framing and DER structure checks do not validate a certificate, establish
trust, or verify a signature; see [PEM.md](./PEM.md) for limits.

Helpers for reading public X.509 metadata, DER/PEM conversion and SHA-256
fingerprints, plus synthetic EC/RSA/Ed25519 CA and leaf issuance and PKCS#10 CSR
creation with Web Crypto. Generated private keys are nonextractable.

`verifyCertificateSignature` verifies a signature against the explicitly
provided issuer public key after checking the issuer name. Issuance checks CA
constraints and key usage and confirms the issuer private key matches that
certificate's public key by verifying the new signature; it does not verify the
issuer certificate's own signature or chain. Neither helper validates a
certification path, revocation, policy, or trust. CSR verification proves
possession of the corresponding key, not the truth of the requested identity.
`inspectCertificateExtensions` reports OIDs, critical bits, and supported SAN,
key-usage and EKU values; it is not extension policy processing.

The portable certificate helper limits requested validity to 398 days, and
issued validity must fit inside the supplied issuer's validity interval (an
implicit lifetime is capped to that interval). Newly generated leaf keys are
returned as nonextractable keypairs; alternatively, callers may supply a
public key. CSR issuance verifies proof of possession but takes the subject and
all extensions from the caller's explicit issuance options; it never copies
CSR-requested extensions as authorization. Issuance supports intermediate CA
path length, DNS/IP SAN, key usage, EKU, Authority Information Access OCSP and
CA Issuers URI locations, certificate policy OIDs, and custom DER extensions.
AIA locations are encoded only; they are never fetched. Policy qualifiers are
not supported. Custom extensions cannot replace builder-managed extension OIDs,
must have unique OIDs, and are limited to 100 values of at most 1 MiB each
within a 2 MiB aggregate extension-payload limit. A custom value must contain
one definite-length TLV with canonical length encoding and no trailing bytes.
The outer tag and contents (including nested DER structure and extension
semantics) are not validated; the bytes are embedded unchanged in `extnValue`.
URI values must be absolute ASCII URIs of at most 2048 characters, with no
whitespace or controls; OIDs are dotted-decimal and limited to 128 characters.
Options, nested arrays, and custom DER buffers are copied and validated before
async key generation or CSR verification. These extensions are carried into
both generated certificates and CSRs, and CSR extensions remain untrusted
requests rather than issuance authorization. It is not a general PKIX path
validator or a production CA: callers must protect their issuer signing key
and make their own authorization and trust decisions. Supported key
algorithms depend on the active Web Crypto provider; ECDSA P-384/P-521 and
Ed25519 may be unavailable in some runtimes.
Without an explicit subject-key algorithm, issuance matches the issuer key
family (including RSA); with a caller-provided public key, that algorithm
option is not used for the subject. Subjects and SAN/EKU collections have
explicit size bounds, and serials are positive hexadecimal integers within
the RFC 5280 20-octet limit.
Post-quantum support includes parsing ML-DSA/ML-KEM identifiers, verifying one
ML-DSA certificate signature with an explicitly supplied issuer key, and two
issuance APIs: `issuePqCertificate` is low-level encoding with an opaque ML-DSA
signer, while `issuePqCertificateFromIssuer` applies conservative local checks
against an explicitly supplied issuer certificate. The latter checks CA
constraints/key usage, issuer-name and signer-key binding, validity containment,
and subordinate-CA path length. Neither API validates the issuer signature or
chain, authenticates an identity, or establishes trust; ML-KEM operations are
not provided. See [PQ.md](./PQ.md) for the profile and caller responsibilities.
There is no private-key import, persistent key storage, network access,
trust-store integration, or revocation checking.

## Synthetic issuance

Issuance returns the certificate and its generated nonextractable subject
keypair when no public key is supplied:

```ts
import { createCertificateAuthority, issueCertificate } from "jsr:@neotales/x509";

const { certificate: issuer, keys: issuerKeys } = await createCertificateAuthority({
  subject: "CN=synthetic issuer",
});
const { certificate, keys } = await issueCertificate(issuer, issuerKeys.privateKey, {
  subject: "CN=service.synthetic.test",
  dnsNames: ["service.synthetic.test"],
});
if (!keys || keys.privateKey.extractable) throw new Error("Expected an ephemeral nonextractable key");
console.log(certificate.subject);
```

Pre-release source users whose `issueCertificate` returned a bare certificate
should destructure the current `{ certificate, keys }` result as shown above.

## Deno

Save this as `inspect-certificate.ts`, then run
`deno run --allow-read inspect-certificate.ts ./certificate.pem`:

```ts
import { certificateSha256, parseCertificate } from "jsr:@neotales/x509";

const inputPath = Deno.args[0];
if (!inputPath) {
  throw new Error(
    "Usage: deno run --allow-read inspect-certificate.ts <certificate.pem>",
  );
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
subarray handling, hashing, malformed inputs, synthetic certificate/CSR
generation, intermediate issuance, extension inspection and signature
verification. They do not validate certificate trust. A synthetic certificate
and CSR carrying AIA, policy, and custom extensions were also inspected
independently with OpenSSL's `x509 -text` and `req -text` commands.

## OpenSSH certificates

`openssh_certificate.ts` provides `parseOpenSshCertificate` for bounded
structural parsing and `verifyOpenSshCertificate` for signature verification
against an explicitly supplied CA public-key blob and caller-supplied type,
principal, and Unix-seconds time policy. Verification rejects critical options
unless their names are explicitly allowed. Parsing alone is not verification,
and verification does not perform SSH login, principal canonicalization,
revocation checks, or a broader CA trust-chain decision.

Supported certificate subject/CA families mirror the Rust verifier's public SSH
set: Ed25519, RSA, ECDSA P-256/P-384/P-521, ML-DSA-44/65/87, ML-DSA-44+Ed25519,
and ML-DSA-87+P-384. RSA signatures must use `rsa-sha2-256` or `rsa-sha2-512`.
Hybrid signatures require both component signatures; neither component can be
used as a fallback. ML-DSA uses the pinned `@noble/post-quantum` 0.7.1
implementation; Ed25519, RSA, and ECDSA use Web Crypto. Runtime Web Crypto
support can vary. DSA, security-key, and other composite algorithms fail with
`UNSUPPORTED_ALGORITHM`.

```ts
import {
  parseOpenSshCertificate,
  verifyOpenSshCertificate,
} from "jsr:@neotales/x509";

const certificate = parseOpenSshCertificate(certificateBlob);
await verifyOpenSshCertificate(certificate, trustedCaPublicKeyBlob, {
  type: "host",
  principal: "host.example",
  now: BigInt(Math.floor(Date.now() / 1000)),
});
```

## Independent interoperability

The opt-in synthetic interoperability check is documented in
[`test/interop/x509/README.md`](https://github.com/neotales/js-crypto/blob/dev/test/interop/x509/README.md). It requires
OpenSSL, Node.js, .NET, and VaelJS and performs no network or trust-store
operations.
