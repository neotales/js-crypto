# Runtime testing

`bun run test:matrix` runs each selected package on each selected runtime and
writes the full report to `.build/test-matrix.json`. It exits non-zero if a
selected runtime fails or omits its completion marker. The default selection
is all four packages (`crypto`, `age`, `keepass`, `x509`) and all 16 lanes.

ClearScript support was retired because upcoming VaelJS .NET support replaces
it as the .NET JavaScript embedding path; there is no `clearscript` lane.
CI requires Bun, Node, and Deno across all four packages; VaelJS and VaelJS
Lite compatibility modes are checked against all four packages, while native
modes check `crypto`, `age`, and `x509`.

The Bun/Node/Deno rows are the required portable baseline. Other rows are
narrow compatibility smoke tests, not a claim that every package supports
every host. In particular, a host lacking required web APIs or an installed
browser is reported as failed or unavailable rather than silently treated as
passing.

The latest full local run tested all 16 lanes against four packages (64
cells). Each cell is marked passed, failed, or unavailable:

| Lane | crypto | age | keepass | x509 |
| --- | --- | --- | --- | --- |
| bun | passed | passed | passed | passed |
| async | passed | passed | passed | passed |
| node | passed | passed | passed | passed |
| deno | passed | passed | passed | passed |
| ende | passed | passed | passed | passed |
| quickjs | passed | failed | failed | failed |
| workerd | passed | passed | passed | passed |
| txiki | passed | passed | passed | passed |
| jerry | passed | failed | failed | failed |
| chromium | passed | passed | passed | passed |
| firefox | passed | passed | passed | passed |
| webkit | unavailable | unavailable | unavailable | unavailable |
| vaeljs | passed | passed | failed | passed |
| vaeljs-native | passed | failed | failed | failed |
| vaeljs-lite | passed | passed | failed | passed |
| vaeljs-lite-native | passed | failed | failed | failed |

Summary: 46 passed, 14 failed, 4 unavailable. QuickJS and
VaelJS-native failures involved missing `TextEncoder` / `TextDecoder`; Jerry
failed with a `ReferenceError` in age and keepass and a `SyntaxError` in x509.
VaelJS keepass's HMAC operation was unavailable. WebKit's Playwright host
reported missing system browser libraries and was classified unavailable.

The four VaelJS alpha.16 profiles were measured together against all four
crypto packages: 14 passed and 2 failed. Both failures are the native
VaelJS/VaelJS Lite KeePass suite's OTP URI formatting case: native profiles do
not expose `URL` / `URLSearchParams`, so formatting returns
`OTP URI fields are invalid`. Compatibility profiles passed all four packages;
native profiles passed `crypto`, `age`, and `x509`. Native SHA1 HOTP now works
alongside SHA256 and SHA512 in all four profiles, verified separately by an
independent public-package consumer using four public synthetic RFC vectors
(16/16 assertions across the four profiles). That probe does not establish
general crypto or URI support. These are measured results, not blanket support
claims.

Each native profile's positive probe passed and its negative probe confirmed
rejection of `node:assert`; compatibility probes confirmed `process`, `Buffer`,
and `vael:env` were present. This report reflects VaelJS and VaelJS Lite
`v0.0.0-alpha.16`.

These results are an observed smoke-test snapshot, not permanent support
guarantees. Review `.build/test-matrix.json` for exact command output and
assertion counts from the latest local run.

Selections are comma-separated, reject duplicates and unknown names:

```sh
TEST_LANES=bun,node,deno bun run test:matrix
TEST_LANES=vaeljs,vaeljs-lite bun run test:matrix
TEST_LANES=vaeljs-native,vaeljs-lite-native TEST_PACKAGES=crypto,age,x509 bun run test:matrix
TEST_PACKAGES=crypto,keepass bun run test:matrix
```

The `async` lane runs the same asynchronous suite twice, with the second run
scheduled through an additional awaited microtask. It requires equal,
positive assertion counts; it is not an alias for the normal Bun lane.

`TEST_TIMEOUT_MS` sets the per-cell timeout (default 60000 ms).
