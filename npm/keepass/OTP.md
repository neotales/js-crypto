# Portable HOTP and TOTP

`otp.ts` is a standalone in-memory implementation of HOTP (RFC 4226) and TOTP
(RFC 6238). It has no clock, network, storage, account-login, or KeePass
integration. Supply the secret bytes and time/counter explicitly. Codes are
short-lived authenticators, not encryption keys.

```ts
import { hotp, totp } from "./otp.ts";

const secret = new TextEncoder().encode("synthetic test key");
const codeAtCounter = hotp(secret, 42n);
const codeAtTime = totp(secret, 1_700_000_000_000);
console.log(codeAtCounter, codeAtTime);
```

HOTP and standard TOTP default to SHA1 and six digits. Supported hashes are
SHA1, SHA256, and SHA512; standard numeric codes may have 6, 7, or 8 digits.
TOTP defaults to a 30-second period. The timestamp is Unix milliseconds and is
never read from a system clock. HOTP counters are `bigint` values in the
unsigned 64-bit range. TOTP also supports the portable Steam Guard five-letter
alphabet via `{ encoder: "steam" }`.

HOTP/TOTP are synchronous and compute HMAC through `@neotales/crypto`
(`hmacSha1`/`hmacSha256`/`hmacSha512`, pure-JS `@noble/hashes`) on every
runtime. There is no WebCrypto, Node, or `Vael.getBuiltInModule` probing, and
no capability-denial fallback: a denied builtin can never be bypassed through
`process.getBuiltinModule`. `verifyHotp(code, secret, counter, options?)` and
`verifyTotp(code, secret, timeMs, options?)` verify codes with a bounded
lookahead/window. `parseOtpUri`/`formatOtpUri` use a strict pure-JS
`otpauth://` parser/formatter (no `URL`/`URLSearchParams`), so the module works
identically on VaelJS native profiles, QuickJS, and other engines without
those globals.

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
