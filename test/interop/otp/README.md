# OTP peer interoperability

`otp.interop.test.ts` builds and runs the actual JavaScript, Rust, and .NET OTP
implementations. It pins Rust `rs-keepass` at
`b44c40df8f85816dad768da1b47c4de78220b197` and dn-lib at
`2bd3108166c8725275011b49ffeb10cb6aac1d3f`; the source checkouts are supplied
through `RUST_KEEPASS_SOURCE` and `DN_LIB_SOURCE`. The harness archives those
exact revisions into disposable scratch space before building peers. Cargo
creates its lockfile and build output there; NuGet and the .NET CLI use separate
scratch caches, and ASP.NET development-certificate generation is disabled.

The harness compares canonical URI writers and exercises every cross-peer
direction: JS→Rust, JS→.NET, Rust→JS, Rust→.NET, .NET→JS, and .NET→Rust. Each
direction covers HOTP and TOTP. Readers must agree on type, label, issuer,
secret match, HMAC algorithm, digits, and type-specific counter/period, and
reproduce the RFC code. The only secret material is the public RFC 4226/6238
example key; labels are protocol-vector names, not account identities.

Use the staged VaelJS runner with both revision-checked source checkouts set in
the environment, then run `vjs test test/interop/otp/otp.interop.test.ts`. The
test suppresses peer stdout/stderr and reports only sanitized failures; URI text
is consumed in memory and is not printed or included in assertion errors.

## Shared profile and intentional differences

The compared standard profile is limited to the common interoperable fields:
SHA1, six digits for HOTP or eight for TOTP, counter zero or a 30-second period,
and no issuer. It uses the RFC 4226 code at counter zero (`755224`) and the RFC
6238 SHA1 code at Unix second 59 (`94287082`). JavaScript receives that instant
as `59_000` milliseconds; Rust's `generate_code` receives Unix seconds; .NET
receives `DateTimeOffset.FromUnixTimeSeconds(59)`. The test asserts the
resulting code, so a seconds/milliseconds mismatch fails.

The common-profile test does not narrow any implementation's API. The peers
differ outside that intersection: JS allows standard seven-digit codes, Rust
also exposes its Steam five-character TOTP encoder, and .NET supports standard
six/eight-digit codes. Rust's URI formatter does not percent-encode its path and
query components, while JS and .NET do; Rust's parser also treats the path label
literally rather than percent-decoding it. .NET and JS support escaped
issuer/account labels; Rust's parser does not split the issuer prefix from the
account label the same way. This matrix therefore uses unescaped ASCII labels
and omits issuer metadata rather than silently weakening any peer's behavior.
These are documented profile differences, not product changes.
