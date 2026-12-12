# PQ certificate parsing and signature checks

`pq.ts` identifies RFC 9881 ML-DSA-44/65/87 signature and subject-key OIDs and
RFC 9935 ML-KEM-512/768/1024 subject-key OIDs. It strictly parses the DER
certificate envelope, requires PQ `AlgorithmIdentifier` parameters to be absent,
checks the RFC-defined ML-DSA signature/public-key and ML-KEM public-key byte
lengths, and returns copied signature/public-key octets plus the exact encoded
`TBSCertificate`. A malformed-length public key is rejected rather than
reported as a usable key. A structurally valid result is not a trust decision.

`verifyPqCertificateSignature` takes the issuer's ML-DSA algorithm and raw
public key explicitly. It uses pure FIPS 204 ML-DSA verification with empty
context over the exact TBS bytes. The key must be the certificate issuer's key;
the certificate subject key is not implicitly used. It checks RFC 9881
key/signature lengths before invoking the backend, propagates backend errors,
and returns `false` only when the backend rejects a correctly sized signature.
An optional verifier override is a trusted cryptographic backend extension
point; by default the pinned noble primitive is used.

This checks only one signature with an issuer key supplied by the caller. It
does not establish that key's identity, validate a chain, apply RFC 5280 name,
time, constraints, usage or critical-extension rules, check revocation, or
establish trust. ML-KEM is a subject-key algorithm, not a certificate-signature
algorithm; KEM presence alone does not make a TLS or Docker client compatible.
No ML-KEM encapsulation or decapsulation is performed here.

The pinned primitive is `@noble/post-quantum@0.7.1` (npm tarball integrity
`sha512-+P9981IiAnVh+rmcubozzVwrEy3XsN/tMhTnvsjV9VDaYpOnNCqWqKo2FLWxbu92YHfjGIlE5XnW175UK+ln+Q==`).
It is pure JavaScript and supports major runtimes, but its security notes do
not claim constant-time execution or an independent audit. Its ML-DSA
implementation has been tested here against generated valid/invalid signatures
for each parameter set and a separate public ML-DSA-87 certificate fixture.
Production suitability and target-runtime coverage remain the integrator's
responsibility.

`pq_issue.ts` is a low-level v3 certificate encoding primitive, not a CA policy
engine. It accepts canonical issuer and subject Name DER (each at most 16 KiB),
a positive serial whose DER INTEGER fits in 20 octets, validity, a declared
subject algorithm, bounded DER SPKI (at most 4 KiB), and an opaque ML-DSA signer.
These bounds are checked before ASN.1 parsing or integer conversion. It copies
caller-owned byte inputs and date instants before constructing the certificate.

The signer callback must implement pure FIPS 204 ML-DSA with empty context and
return exactly the RFC-defined signature length. It receives a mutable copy of
the exact DER TBSCertificate and may retain or mutate that copy; those actions
do not change the bytes verified or encoded. The callback's returned signature
is snapshotted once; that same immutable snapshot is verified and embedded.
Synchronous throws and asynchronous rejections from the provider propagate.
Wrong signature type/length throws `TypeError`; a correctly sized signature
that does not verify throws `Error`. No private-key bytes are accepted or
handled by this API.

The API takes only an issuer Name and signer SPKI, not an issuer certificate.
The caller is responsible for checking that the Name and key are bound to the
intended issuer; that the issuer is authorized as a CA with `keyCertSign`; and
that the child's validity and subordinate-CA path length fit within the
issuer's validity and path-length constraints. It does not validate the issuer
certificate, its signature, a chain, or trust.

### Issuer-aware local policy helper

`issuePqCertificateFromIssuer` is exported from the package root for callers
that want a conservative local profile checked against a supplied issuer
certificate:

```ts
import { issuePqCertificateFromIssuer } from "jsr:@neotales/x509";

const childDer = await issuePqCertificateFromIssuer({
  issuerCertificate: issuerCertificateDer,
  subjectName: childNameDer,
  serialNumber: 2n,
  notBefore: new Date("2026-03-01T00:00:00Z"),
  notAfter: new Date("2026-11-01T00:00:00Z"),
  now: new Date("2026-06-01T00:00:00Z"),
  subjectKeyAlgorithm: "mlkem768",
  subjectPublicKeyInfo: childSubjectSpkiDer,
  signer: issuerSigner,
});
```

The helper requires critical Basic Constraints and Key Usage on the issuer,
`cA = true`, and the `keyCertSign` bit. It checks the issuer's validity at
`now` (which defaults to the current time), requires the child validity to be
contained by the issuer validity, and binds the signer SPKI byte-for-byte to
the issuer certificate subject SPKI. The child issuer Name is taken from that
certificate rather than accepted separately.

For an issuer with path length `N`, issuing a subordinate CA requires an
explicit child path length no greater than `N - 1`; this conservative local
rule also decrements self-issued subordinate CAs. A parent without a path
length constraint delegates no numeric limit through this helper. The issuer
certificate is bounded to 128 KiB and structurally bounded before parsing.
These checks are not a chain validator: the helper does not verify the issuer
certificate signature, authenticate its identity, build or validate a parent
chain, check revocation, or establish trust. Callers must make those trust and
authorization decisions independently. These requirements are a local
issuance profile, not a general RFC 5280 path-validation result.

For CA certificates, the issuer must be an ML-DSA signer and the subject key
must also be ML-DSA; the module emits critical Basic Constraints and critical
Key Usage. For ML-DSA leaves, Key Usage is critical digitalSignature. For
ML-KEM subjects, Key Usage is critical keyEncipherment only and CA issuance is
rejected, consistent with RFC 9935. These narrow defaults are not a full
certificate profile or RFC 5280 path-validation implementation.

### Synthetic in-memory issuance example

This runnable source example creates an ephemeral synthetic self-signed CA
certificate; it is not a production CA recipe and does not establish trust.
Production callers must perform the issuer-policy checks above. The private
key remains in the provider closure and is never supplied to the issuance API.
Run the complete example from the repository root with:

```sh
deno run --config jsr/x509/deno.json test/interop/pq-cert/issuance-example.ts
```

It issues a synthetic CA in memory and demonstrates rejection of a wrong-sized
provider signature. No keys or certificates are written to disk.
