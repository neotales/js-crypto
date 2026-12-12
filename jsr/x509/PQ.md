# PQ certificate parsing and signature checks

`pq.ts` identifies RFC 9881 ML-DSA-44/65/87 signature and subject-key OIDs and
RFC 9935 ML-KEM-512/768/1024 subject-key OIDs. It strictly parses the DER
certificate envelope, requires PQ `AlgorithmIdentifier` parameters to be absent,
and returns copied signature/public-key octets plus the exact encoded
`TBSCertificate`. A structurally valid result is not a trust decision.

`verifyPqCertificateSignature` takes the issuer's ML-DSA algorithm and raw
public key explicitly. Its callback must implement **pure** FIPS 204 ML-DSA
verification with the empty context over the exact TBS bytes. For example, an
integrator can adapt a pinned `@noble/post-quantum` release's
`ml_dsa44` / `ml_dsa65` / `ml_dsa87` `verify(signature, message, publicKey)`
methods. The callback has to map these names to those algorithms and preserve
the argument order. The primitive is deliberately injected so this module does
not select a runtime, fetch an implementation, or imply a dependency that the
package manifest has not pinned.

This checks only one signature with an issuer key supplied by the caller. It
does not establish that key's identity, validate a chain, apply RFC 5280 name,
time, constraints, usage or critical-extension rules, check revocation, or
establish trust. ML-KEM is a subject-key algorithm, not a certificate-signature
algorithm; KEM presence alone does not make a TLS or Docker client compatible.
No ML-KEM encapsulation or decapsulation is performed here.

Suggested maintained primitive: `@noble/post-quantum@0.7.1`, npm tarball
integrity `sha512-+P9981IiAnVh+rmcubozzVwrEy3XsN/tMhTnvsjV9VDaYpOnNCqWqKo2FLWxbu92YHfjGIlE5XnW175UK+ln+Q==`.
Its documented exports are `ml_dsa44`, `ml_dsa65`, and `ml_dsa87` from
`@noble/post-quantum/ml-dsa.js`; adapt each `.verify(signature, message,
publicKey)` to `MlDsaVerifier`. It is pure JavaScript and supports major
runtimes, but its own security notes do not claim constant-time execution or an
independent audit. Integrators must pin it in the package manifests, audit its
suitability for the target, and test real valid/invalid signatures on supported
runtimes before enabling verification. This implementation does not import
that dependency because manifest/export wiring is intentionally left to the
integrator.
