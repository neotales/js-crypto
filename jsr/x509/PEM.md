# PEM and DER validation

`decodePem` accepts exactly one PEM block, with matching uppercase labels and canonical base64.
It allows surrounding ASCII whitespace, returns the decoded bytes and source offsets, and enforces
a 1 MiB default decoded-size limit (`maxBytes` can set another non-negative safe integer).

`validateDer` checks one complete DER value, including canonical lengths and basic primitive
constraints. This is generic encoding validation, not an ASN.1 schema parser, certificate/CSR
validator, signature check, chain verification, or trust decision. The returned bytes are a copy.
Use labels such as `CERTIFICATE`, `CERTIFICATE REQUEST`, or `PUBLIC KEY` as descriptive framing;
the generic decoder does not infer schema from a label.

```ts
import { decodePem, validateDer } from "./pem.ts";

const block = decodePem(pemText);
if (block.label !== "CERTIFICATE") throw new TypeError("Expected a certificate PEM label");
const checkedDer = validateDer(block.der);
```

`OIDS` in `oids.ts` names commonly used public-key, signature, and X.509 extension identifiers.
