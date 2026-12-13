# Changelog

## Pre-1.0

### 0.0.0-alpha.0 (unreleased)

First family release of `neotales/js-crypto` under lockstep versioning:

- `@neotales/crypto` — cryptographic primitives (Shamir, stream ciphers,
  KDBX primitives, .NET envelope interop).
- `@neotales/age` — binary age v1 encryption helpers (pinned
  `age-encryption`); not independently audited.
- `@neotales/keepass` — KDBX inspection/editing and standalone HOTP/TOTP
  helpers; depends on `@neotales/crypto` and must publish after it.
- `@neotales/x509` — X.509 certificate metadata, PEM, SSH wire/certificate,
  and post-quantum helpers.

Security caveat: unaudited, not constant-time. Tested scope is documented in
`docs/interop.md` and `docs/runtime-testing.md`.
