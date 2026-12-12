import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { AsnConvert } from "@peculiar/asn1-schema";
import {
  AlgorithmIdentifier,
  AttributeTypeAndValue,
  AttributeValue,
  Name,
  RelativeDistinguishedName,
  SubjectPublicKeyInfo,
} from "@peculiar/asn1-x509";
import { issuePqCertificate, PQ_OIDS } from "../../../jsr/x509/mod.ts";

function name(commonName: string): Uint8Array {
  const value = new AttributeValue({ utf8String: commonName });
  const atv = new AttributeTypeAndValue({ type: "2.5.4.3", value });
  return new Uint8Array(AsnConvert.serialize(new Name([new RelativeDistinguishedName([atv])])));
}

const keys = ml_dsa65.keygen();
const publicKeyInfo = new Uint8Array(AsnConvert.serialize(new SubjectPublicKeyInfo({
  algorithm: new AlgorithmIdentifier({ algorithm: PQ_OIDS.mldsa65 }),
  subjectPublicKey: keys.publicKey.slice().buffer,
})));
const issuerName = name("Synthetic example CA");
const signer = {
  algorithm: "mldsa65" as const,
  publicKeyInfo,
  sign: (message: Uint8Array) => ml_dsa65.sign(message, keys.secretKey, { context: new Uint8Array() }),
};

const der = await issuePqCertificate({
  issuerName,
  subjectName: issuerName,
  serialNumber: 1n,
  notBefore: new Date("2026-01-01T00:00:00Z"),
  notAfter: new Date("2027-01-01T00:00:00Z"),
  subjectKeyAlgorithm: "mldsa65",
  subjectPublicKeyInfo: publicKeyInfo,
  isCertificateAuthority: true,
  signer,
});
console.log(`Issued ${der.length} bytes of synthetic public certificate DER`);

try {
  await issuePqCertificate({
    issuerName,
    subjectName: issuerName,
    serialNumber: 2n,
    notBefore: new Date("2026-01-01T00:00:00Z"),
    notAfter: new Date("2027-01-01T00:00:00Z"),
    subjectKeyAlgorithm: "mldsa65",
    subjectPublicKeyInfo: publicKeyInfo,
    signer: { ...signer, sign: () => new Uint8Array(1) },
  });
  throw new Error("expected invalid signature length to be rejected");
} catch (error) {
  if (!(error instanceof TypeError)) throw error;
  console.log("Rejected invalid provider signature length");
}
