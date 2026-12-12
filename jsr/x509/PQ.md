# PQ certificate parsing and signature checks

`pq.ts` identifies RFC 9881 ML-DSA-44/65/87 signature and subject-key OIDs and
RFC 9935 ML-KEM-512/768/1024 subject-key OIDs. It strictly parses the DER
certificate envelope, requires PQ `AlgorithmIdentifier` parameters to be absent,
and returns copied signature/public-key octets plus the exact encoded
`TBSCertificate`. A structurally valid result is not a trust decision.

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
