# Shamir interoperability probe

This test compares the public `@neotales/crypto` JavaScript API with the
`Neotales.Crypto.ShamirSecretSharing` implementation from `dn-lib` commit
`2bd3108166c8725275011b49ffeb10cb6aac1d3f`. It exchanges synthetic share
objects through JSON; it does not define or claim a standardized wire format.
The object fields are `index` and base64-encoded `value`. A consumer must
explicitly agree on field names, encoding, bounds, and threshold metadata before
these in-memory APIs can interoperate as a protocol.

No matching public Neotales Rust Shamir implementation was identified, so this
probe makes no Rust interoperability claim. Test data is synthetic and contains
no real secrets or key material.

The test requires Node.js, the .NET 11 SDK, and `DN_LIB_ROOT` set to a checkout
of `dn-lib` containing the pinned commit. It imports the generated npm package,
so on a clean checkout build it first:

```sh
npm ci
npm run build
DN_LIB_ROOT=/path/to/dn-lib node --test test/interop/shamir/shamir.test.mjs
```

CI performs the same install/build before running this probe.

It builds in an isolated temporary directory with isolated NuGet caches and
disabled development certificates. Only framework-provided .NET dependencies
are used.
