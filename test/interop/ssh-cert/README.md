# OpenSSH certificate cross-check

This test compares the JavaScript verifier with `neotales-x509::ssh_cert::verify_certificate`
at rs-x509 commit `8ddc9b0`. Point `RS_X509_REVIEW` at an existing local checkout
of that exact commit, then run:

```sh
export RS_X509_REVIEW="<local rs-x509 checkout>"
deno test --allow-env=RS_X509_REVIEW --allow-run=git,rustup \
  --allow-read --allow-write test/interop/ssh-cert/interop.test.ts
```

The check verifies the checkout revision locally and invokes Cargo with
`--offline`. Certificate bytes and public CA keys are passed to the Rust oracle
through stdin; no certificate, key, or fixture is persisted. Signing keys are
generated or derived in test memory only. This test does not access system SSH
configuration, identities, agents, or network services. Cargo build files and
artifacts are created in a disposable OS temporary directory and removed after
the run.

The vectors cover Ed25519, RSA/SHA-256, P-256 ECDSA, pure ML-DSA-44/65/87,
ML-DSA-44+Ed25519, and ML-DSA-87+P-384, with positive, tampered-signature,
principal, validity-time, and supplied-CA mismatch cases. Both components of
the ML-DSA-44+Ed25519 hybrid are independently tampered. Acceptance is compared
with the Rust verifier and the expected policy result.

The JS verifier still does not implement DSA, security-key certificates,
ordinary P-384/P-521 ECDSA certificates, ML-DSA-65 hybrids, or composite
algorithms beyond the two named above. Web Crypto support also varies by
runtime. Unsupported algorithms fail closed rather than falling back.
