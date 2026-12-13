# Portable HOTP and TOTP

`otp.ts` is a standalone in-memory implementation of HOTP (RFC 4226) and TOTP
(RFC 6238). It has no clock, network, storage, account-login, or KeePass
integration. Supply the secret bytes and time/counter explicitly. Codes are
short-lived authenticators, not encryption keys.

```ts
import { hotp, totp } from "./otp.ts";

const secret = new TextEncoder().encode("synthetic test key");
const codeAtCounter = await hotp(secret, 42n);
const codeAtTime = await totp(secret, 1_700_000_000_000);
console.log(codeAtCounter, codeAtTime);
```

HOTP and standard TOTP default to SHA1 and six digits. Supported hashes are
SHA1, SHA256, and SHA512; standard numeric codes may have 6, 7, or 8 digits.
TOTP defaults to a 30-second period. The timestamp is Unix milliseconds and is
never read from a system clock. HOTP counters are `bigint` values in the
unsigned 64-bit range. TOTP also supports the portable Steam Guard five-letter
alphabet via `{ encoder: "steam" }`.

Under Vael, HMAC uses `vael:crypto.hmacAsync` first when available. If the
native module or method is absent, the library checks
`Vael.getBuiltInModule("node:crypto")`. Only when that lookup returns
`undefined` may it check `process.getBuiltinModule("node:crypto")`; profiles
without `process` simply have no process fallback. VaelJS and VaelJS Lite
alpha.16 passed synthetic HOTP SHA1, SHA256, and SHA512 RFC vectors in both
compatibility and native profiles. This is a narrow observation, not a general
claim of Vael crypto support.

The native profiles do not provide `URL` / `URLSearchParams`; consequently
the KeePass runtime smoke suite's OTP URI formatting case fails there with
`OTP URI fields are invalid`. That failure is separate from HMAC and code
generation. The compatibility profiles pass the complete KeePass suite.
An independent public-package consumer also passed four synthetic RFC HOTP /
TOTP vectors in all four VaelJS alpha.16 profiles. No real credentials are
used. In other runtimes, the existing WebCrypto path remains. An operation
failure in any selected backend is reported as `OtpError`
(`CRYPTO_UNAVAILABLE`) and is never retried.

`encodeOtpSecret` and `decodeOtpSecret` implement case-insensitive RFC 4648
Base32 conversion with optional exact padding and ASCII whitespace. URI labels
preserve colons: an unescaped colon separates issuer from account, while colons
within either part are percent-encoded. `parseOtpUri` and `formatOtpUri` handle
validated `otpauth://hotp` and `otpauth://totp` URIs, including portable `image`
metadata and the Steam encoder parameter. HOTP accepts a counter but no period;
TOTP accepts a period but no counter. Parsing rejects duplicate/unknown
parameters, malformed Base32, and inconsistent type-specific fields. Errors use
`OtpError` with stable codes; messages do not include input values.

The test vectors are the published RFC 4226 Appendix D and RFC 6238 Appendix B
vectors only. They do not contain real credentials.
