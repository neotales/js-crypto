# X.509 interoperability check

From the repository root, after `npm ci`, run:

```sh
npm run build
vjs --no-allow-remote --no-npm test/interop/x509/run.vts
```

The VaelJS entrypoint invokes the native Node test against the generated npm
twin. The test generates a short-lived synthetic root, intermediate, leaf,
and CSR in memory using the current JS builder. Private keys stay
nonextractable and are never serialized. Only public certificate DER/PEM and
the public CSR are passed to the independent tools. Public PEM files and all
.NET build/cache output are confined to one temporary directory and removed
on completion.

OpenSSL independently inspects leaf subject, issuer, validity, DNS/IP SAN,
key usage and EKU; verifies the certificate chain for server authentication;
and checks CSR proof of possession. A small .NET `X509Certificate2` program
builds the chain against an explicitly supplied in-memory custom root (no
system roots or revocation lookups), checks SAN/EKU/key usage and validity,
and loads the CSR with signature validation. It also generates a separate
synthetic public-only .NET certificate which the JS parser and signature
verifier consume. .NET restore uses the checked-in `NuGet.Config` with sources
cleared, and its CLI home, package cache, and build output are isolated under
the temporary directory.

Requirements: OpenSSL CLI, Node.js, a .NET 11 SDK/runtime, and VaelJS. The
check makes no outbound connections and does not alter trust stores or system
configuration. It validates signature and chain interoperability for these
synthetic profiles, not broad PKIX policy or compatibility with production
certificates. A pinned rs-x509-produced public certificate vector is not
included yet: the read-only reference checkout's pinned builder could not be
compiled offline because its Cargo cache lacked `cc v1.13.0`; fetching it was
outside this check's no-network boundary.
