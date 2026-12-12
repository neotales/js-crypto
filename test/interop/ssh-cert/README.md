# OpenSSH certificate cross-check

This test compares the JavaScript verifier with
`neotales-x509::ssh_cert::verify_certificate` at the pinned rs-x509 revision in
`Cargo.toml`. Run from the repository root:

```sh
deno test --allow-run=rustup \
  --allow-read --allow-write test/interop/ssh-cert/interop.test.ts
```

Cargo uses `--locked` and the committed `Cargo.lock`; it fetches only the pinned
public Rust dependency and its public crates.io dependencies when missing.
Certificate bytes and public CA keys are passed to the Rust oracle through
stdin; no certificate, key, or fixture is persisted. Signing keys are generated
or derived in test memory only. This test does not access system SSH
configuration, identities, agents, or network services. Cargo artifacts are
created in a disposable OS temporary directory and removed after the run.

The vectors cover Ed25519, RSA/SHA-256, ECDSA P-256/P-384/P-521, pure
ML-DSA-44/65/87, ML-DSA-44+Ed25519, and ML-DSA-87+P-384, with positive,
tampered-signature, principal, validity-time, and supplied-CA mismatch cases.
Both components of the ML-DSA-44+Ed25519 hybrid are independently tampered. The
P-384 second component of the ML-DSA-87+P-384 hybrid is tampered too. Acceptance
is compared with the Rust verifier and the expected policy result.

Supported algorithms mirror the Rust verifier's public SSH certificate set:
Ed25519, RSA, ECDSA P-256/P-384/P-521, ML-DSA-44/65/87, ML-DSA-44+Ed25519, and
ML-DSA-87+P-384. DSA, security-key certificates, and any other composite
algorithm remain unsupported. Web Crypto support for ECDSA curves can vary;
unsupported runtime algorithms fail closed rather than falling back.
