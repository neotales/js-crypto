# Post-quantum X.509/OpenSSL peer

From the repository root, build the npm twin with VaelJS available on `PATH`,
then run:

```sh
npm run build
node --test test/interop/pq-cert/*.test.mjs
```

This opt-in comparison is pinned to OpenSSL 4.1.1. It creates fresh synthetic
ML-DSA-44, ML-DSA-65, and ML-DSA-87 signer keys in memory, issues a public
synthetic CA and a synthetic ML-KEM-768 leaf for each through the exported
npm `issuePqCertificateFromIssuer` API, and passes the leaf DER to OpenSSL's
parser on stdin. Only public certificates are written as
short-lived PEM files for `openssl verify`, which requires separate CA and leaf
inputs; the temporary directory is removed even when a check fails. Private
keys are never serialized or sent to OpenSSL.

The checks compare the parsed subject key algorithm with the issuer signature
algorithm (ML-KEM-768 versus the relevant ML-DSA variant), require OpenSSL to
parse both algorithms, and verify the leaf against only the explicitly supplied
synthetic root. System CA files, CA directories, and the default CA store are
disabled. Each variant also alters a signature byte and requires OpenSSL's
specific `certificate signature failure` diagnostic, a nonzero exit status,
and normal process completion.

Observed scope is limited to these three ML-DSA issuer algorithms and an
ML-KEM-768 subject under OpenSSL 4.1.1. It makes no claim about other ML-KEM
parameter sets, other OpenSSL releases, PKIX policy, system trust, revocation,
or trust in any real identity or certificate. This is an independent format
and signature comparison, not an audit or a trust decision.
