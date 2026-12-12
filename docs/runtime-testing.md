# Runtime testing

`bun run test:matrix` runs each selected package on each selected runtime and
writes the full report to `.build/test-matrix.json`. It exits non-zero if a
selected runtime fails or omits its completion marker. The default selection
is all four packages (`crypto`, `age`, `keepass`, `x509`) and all 17 lanes.
CI requires Bun, Node, and Deno across all four packages; VaelJS compatibility
and VaelJS Lite compatibility modes are checked against `crypto`, `age`, and
`x509`, while their native modes are checked against `crypto`.

The Bun/Node/Deno rows are the required portable baseline. Other rows are
narrow compatibility smoke tests, not a claim that every package supports
every host. In particular, a host lacking required web APIs or an installed
browser is reported as failed or unavailable rather than silently treated as
passing.

The latest full local run tested all 15 lanes against four packages (60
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
| clearscript | passed | failed | failed | failed |
| jerry | passed | failed | failed | failed |
| chromium | passed | passed | passed | passed |
| firefox | passed | passed | passed | passed |
| webkit | unavailable | unavailable | unavailable | unavailable |
| vaeljs | passed | passed | failed | passed |
| vaeljs-native | passed | failed | failed | failed |
| vaeljs-lite | passed | passed | failed | passed |
| vaeljs-lite-native | passed | failed | failed | failed |

Summary: 43 passed, 13 failed, 4 unavailable. QuickJS, ClearScript, and
VaelJS-native failures involved missing `TextEncoder` / `TextDecoder`; Jerry
failed with a `ReferenceError` in age and keepass and a `SyntaxError` in x509.
VaelJS keepass's HMAC operation was unavailable. WebKit's Playwright host
reported missing system browser libraries and was classified unavailable.

The four VaelJS profiles were also measured together against all four crypto
packages: 8 passed and 8 failed. Compatibility mode counts were 4 assertions
for age, 5 for crypto, and 4 for x509 on both runtimes; keepass failed in both
with `CRYPTO_UNAVAILABLE` / `HMAC operation failed`. Native mode passed crypto
with 5 assertions. Age and keepass failed with `TextEncoder is not defined`;
x509 failed with `TextDecoder is not defined`. Each native profile's positive
probe passed and its negative probe confirmed rejection of `node:assert`;
compatibility probes confirmed `process`, `Buffer`, and `vael:env` were present.
The run used VaelJS and VaelJS Lite `v0.0.0-alpha.15`. These are measured
results, not grounds to alter product behavior or claim package support.

These results are an observed smoke-test snapshot, not permanent support
guarantees. Review `.build/test-matrix.json` for exact command output and
assertion counts from the latest local run.

Selections are comma-separated, reject duplicates and unknown names:

```sh
TEST_LANES=bun,node,deno bun run test:matrix
TEST_LANES=vaeljs TEST_PACKAGES=crypto bun run test:matrix
TEST_LANES=vaeljs-native TEST_PACKAGES=crypto bun run test:matrix
TEST_LANES=vaeljs-lite,vaeljs-lite-native TEST_PACKAGES=crypto bun run test:matrix
TEST_PACKAGES=crypto,keepass bun run test:matrix
```

The `async` lane runs the same asynchronous suite twice, with the second run
scheduled through an additional awaited microtask. It requires equal,
positive assertion counts; it is not an alias for the normal Bun lane.

`TEST_TIMEOUT_MS` sets the per-cell timeout (default 60000 ms).
