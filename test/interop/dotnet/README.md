# .NET envelope interoperability

This test checks independent writers and readers in both directions: the actual
generated `npm/crypto` twin and `Neotales.Crypto` source at
`neotales/dn-lib` commit `2bd3108166c8725275011b49ffeb10cb6aac1d3f`.
It covers the current default AES-GCM and AES-256-CBC/HMAC profiles, empty,
unaligned, and block-sized plaintexts, non-empty CBC metadata, wrong passwords,
and ciphertext tampering. The password and all input data are synthetic.

Prerequisites: Node 26.15.0, Deno 2.9.9, .NET SDK 11.0.100, and VaelJS
`v0.0.0-alpha.15` on `PATH`. Run from the repository root:

```sh
set -euo pipefail
git clone https://github.com/neotales/dn-lib.git dn-lib
git -C dn-lib checkout --detach 2bd3108166c8725275011b49ffeb10cb6aac1d3f
test "$(git -C dn-lib rev-parse HEAD)" = 2bd3108166c8725275011b49ffeb10cb6aac1d3f
git -C dn-lib sparse-checkout init --no-cone
printf '/crypto/Crypto/src/\n' > dn-lib/.git/info/sparse-checkout
git -C dn-lib read-tree -mu HEAD
npm ci
npm run build
git diff --exit-code -- npm
cp -R dn-lib/crypto test/interop/dotnet/crypto
dotnet build test/interop/dotnet/Interop.csproj
dotnet run --no-build --project test/interop/dotnet/Interop.csproj -- write > interop-dotnet.json
deno test --allow-read=interop-dotnet.json --allow-write=interop-js.json test/interop/dotnet/interop_test.ts
dotnet run --no-build --project test/interop/dotnet/Interop.csproj -- read < interop-js.json
rm -rf dn-lib test/interop/dotnet/crypto interop-dotnet.json interop-js.json
```

The .NET build is deliberately completed before redirecting its writer's stdout
to JSON; build warnings can otherwise corrupt the data stream. The workflow
pins the .NET source commit, tool versions, and GitHub Actions by immutable
commit. It performs no publishing and uses no credentials.
