# PEM and DER validation

`decodePem` accepts exactly one PEM block, with matching uppercase labels on distinct header and
footer lines and canonical base64 on body lines of at most 64 characters. It allows surrounding
ASCII whitespace, returns the decoded bytes and source offsets, and enforces a 1 MiB default
decoded-size limit (`maxBytes` can set another non-negative safe integer). Total framing length is
also bounded to the encoded-size limit plus 1024 characters.

`encodePem` writes a DER value as a PEM block with 64-column base64 body lines.
`validateDer` checks one complete DER TLV tree, definite minimally encoded lengths and a few
primitive constraints. This is not full DER canonicality validation: generic validation cannot
check all primitive semantics or schema constraints. It is not an ASN.1 schema parser, certificate/
CSR validator, signature check, chain verification, or trust decision. The returned bytes are a copy.
Use labels such as `CERTIFICATE`, `CERTIFICATE REQUEST`, or `PUBLIC KEY` as descriptive framing;
the generic decoder does not infer schema from a label.

```ts
import { decodePem, encodePem, validateDer } from "jsr:@neotales/x509/pem";

const block = decodePem(pemText);
if (block.label !== "CERTIFICATE") throw new TypeError("Expected a certificate PEM label");
const checkedDer = validateDer(block.der);
const pemAgain = encodePem(block.label, checkedDer);
```

The same entry is available from npm as `@neotales/x509/pem`. It exposes the
same bounded PEM and DER API as the root package; it does not load the
certificate parsing and issuance entrypoint. `decodePem` defaults to a 1 MiB
decoded-size limit, and `validateDer` is a structural check rather than
certificate validation or a trust decision.

`OIDS` in `oids.ts` names commonly used public-key, signature, and X.509 extension identifiers.
