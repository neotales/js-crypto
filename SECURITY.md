# Security policy

## Reporting a vulnerability

Please do not report vulnerabilities in public issues, discussions, or pull
requests. Use GitHub's **Report a vulnerability** feature on the repository's
Security tab to send a private advisory to the maintainers. Include affected
paths/versions, impact, and a minimal reproduction where safe. Do not include
credentials or personal data.

If private vulnerability reporting is unavailable, contact the maintainers
through a private channel before sharing technical details publicly. Coordinate
remediation and disclosure with the reporter.

## Scope

This repository is unpublished. The `crypto` package contains in-repository
cryptographic implementations that have not received an independent audit. The
`age` package delegates age v1 passphrase and X25519 operations to the pinned
`age-encryption` dependency; this repository has not independently audited the
dependency or its integration. KeePass remains a placeholder. Report security
issues in source, build tooling, dependency integration, or future released
packages through the private reporting channel.
