import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 as kem768 } from "@noble/post-quantum/ml-kem.js";
import { AsnConvert } from "@peculiar/asn1-schema";
import {
  AlgorithmIdentifier,
  AttributeTypeAndValue,
  AttributeValue,
  BasicConstraints,
  Certificate,
  KeyUsage,
  KeyUsageFlags,
  Name,
  RelativeDistinguishedName,
  SubjectPublicKeyInfo,
} from "@peculiar/asn1-x509";
import {
  issuePqCertificate,
  parsePqCertificate,
  PQ_OIDS,
  verifyPqCertificateSignature,
} from "./mod.ts";
import type { PqCertificateSigner } from "./mod.ts";

const denoRuntime = (globalThis as typeof globalThis & { Deno?: { test: (name: string, run: () => void | Promise<void>) => void } }).Deno;
const test = denoRuntime?.test.bind(denoRuntime) ??
  (await (new Function("return import('node:test')") as () => Promise<{ test: (name: string, run: () => unknown) => void }>)()).test;

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function name(commonName: string): Uint8Array {
  const value = new AttributeValue({ utf8String: commonName });
  const atv = new AttributeTypeAndValue({ type: "2.5.4.3", value });
  return new Uint8Array(AsnConvert.serialize(new Name([new RelativeDistinguishedName([atv])])));
}

function spki(algorithm: string, rawKey: Uint8Array, parameters?: ArrayBuffer): Uint8Array {
  const keyInfo = new SubjectPublicKeyInfo({
    algorithm: new AlgorithmIdentifier({ algorithm, parameters }),
    subjectPublicKey: Uint8Array.from(rawKey).buffer,
  });
  return new Uint8Array(AsnConvert.serialize(keyInfo));
}

function signerFor(keys: ReturnType<typeof ml_dsa65.keygen>): PqCertificateSigner {
  const publicKeyInfo = spki(PQ_OIDS.mldsa65, keys.publicKey);
  return {
    algorithm: "mldsa65",
    publicKeyInfo,
    sign: (message) => ml_dsa65.sign(message, keys.secretKey),
  };
}

function baseOptions(
  signer: PqCertificateSigner,
  subjectKeyAlgorithm: "mldsa44" | "mldsa65" | "mldsa87" | "mlkem512" | "mlkem768" | "mlkem1024" = "mlkem768",
  subjectPublicKeyInfo = spki(PQ_OIDS.mlkem768, kem768.keygen(new Uint8Array(64).fill(3)).publicKey),
) {
  const issuerName = name("Synthetic PQ CA");
  return {
    issuerName,
    subjectName: name("Synthetic PQ subject"),
    serialNumber: 0x80abcden,
    notBefore: new Date("2026-01-01T00:00:00Z"),
    notAfter: new Date("2027-01-01T00:00:00Z"),
    subjectKeyAlgorithm,
    subjectPublicKeyInfo,
    signer,
  };
}

test("issues a signed ML-KEM leaf certificate with RFC 9935 SPKI and key usage", async () => {
  const issuerKeys = ml_dsa65.keygen(new Uint8Array(32).fill(4));
  const signer = signerFor(issuerKeys);
  const der = await issuePqCertificate(baseOptions(signer));
  const parsed = parsePqCertificate(der);
  assert(parsed.signatureAlgorithm === "mldsa65", "ML-DSA signature OID absent");
  assert(parsed.subjectPublicKeyAlgorithm === "mlkem768", "ML-KEM SPKI OID absent");
  assert(await verifyPqCertificateSignature(parsed, "mldsa65", issuerKeys.publicKey), "issued signature failed independent verifier");
  const cert = AsnConvert.parse(der, Certificate);
  assert(cert.tbsCertificate.version === 2, "certificate is not v3");
  const extensions = cert.tbsCertificate.extensions!;
  assert(extensions.length === 1 && extensions[0].extnID === "2.5.29.15", "leaf keyUsage extension missing or unexpected");
  assert(extensions[0].critical, "keyUsage should be critical");
  const usage = AsnConvert.parse(new Uint8Array(extensions[0].extnValue.buffer), KeyUsage);
  assert(usage.toNumber() === 4, "ML-KEM keyUsage is not keyEncipherment only");
});

test("issues ML-DSA CA certificate with critical BasicConstraints and restricted key usage", async () => {
  const issuerKeys = ml_dsa65.keygen(new Uint8Array(32).fill(5));
  const signer = signerFor(issuerKeys);
  const subjectKeys = ml_dsa65.keygen(new Uint8Array(32).fill(6));
  const der = await issuePqCertificate({
    ...baseOptions(signer, "mldsa65", spki(PQ_OIDS.mldsa65, subjectKeys.publicKey)),
    isCertificateAuthority: true,
    pathLength: 1,
  });
  const cert = AsnConvert.parse(der, Certificate);
  const extensions = cert.tbsCertificate.extensions!;
  const constraintsExtension = extensions.find((extension) => extension.extnID === "2.5.29.19");
  const usageExtension = extensions.find((extension) => extension.extnID === "2.5.29.15");
  assert(constraintsExtension?.critical, "CA basicConstraints not critical");
  assert(usageExtension?.critical, "CA keyUsage not critical");
  const constraints = AsnConvert.parse(new Uint8Array(constraintsExtension.extnValue.buffer), BasicConstraints);
  assert(constraints.cA && constraints.pathLenConstraint === 1, "CA constraints incorrect");
  const usage = AsnConvert.parse(new Uint8Array(usageExtension.extnValue.buffer), KeyUsage);
  assert(usage.toNumber() === (KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign), "CA keyUsage incorrect");
});

test("rejects algorithm mismatch, explicit parameters, invalid lengths and failed signers", async () => {
  const issuerKeys = ml_dsa65.keygen(new Uint8Array(32).fill(7));
  const signer = signerFor(issuerKeys);
  let rejected = false;
  try {
    await issuePqCertificate({ ...baseOptions(signer), subjectPublicKeyInfo: spki(PQ_OIDS.mlkem512, new Uint8Array(800)) });
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("do not match");
  }
  assert(rejected, "subject algorithm mismatch accepted");
  rejected = false;
  try {
    await issuePqCertificate({
      ...baseOptions(signer),
      subjectPublicKeyInfo: spki(PQ_OIDS.mlkem768, new Uint8Array(1184), Uint8Array.of(0x05, 0x00).buffer),
    });
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("parameters");
  }
  assert(rejected, "explicit KEM parameters accepted");
  rejected = false;
  try {
    await issuePqCertificate({ ...baseOptions(signer), subjectPublicKeyInfo: spki(PQ_OIDS.mlkem768, new Uint8Array(1183)) });
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("must be 1184 bytes");
  }
  assert(rejected, "wrong public-key length accepted");
  rejected = false;
  try {
    await issuePqCertificate({ ...baseOptions(signer), isCertificateAuthority: true });
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("cannot be issued as certificate authorities");
  }
  assert(rejected, "ML-KEM CA certificate accepted");
  rejected = false;
  try {
    await issuePqCertificate({ ...baseOptions(signer), pathLength: 0 });
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("pathLength requires");
  }
  assert(rejected, "path length accepted for a leaf");
  rejected = false;
  try {
    await issuePqCertificate({ ...baseOptions(signer), signer: { ...signer, algorithm: "mldsa87" } });
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("do not match signer algorithm");
  }
  assert(rejected, "signer key algorithm mismatch accepted");
  rejected = false;
  try {
    await issuePqCertificate({ ...baseOptions(signer), serialNumber: 0x80n << 152n });
  } catch (error) {
    rejected = error instanceof RangeError && error.message.includes("20-octet");
  }
  assert(rejected, "serial with 21-octet positive DER encoding accepted");
  rejected = false;
  try {
    await issuePqCertificate({
      ...baseOptions({ ...signer, sign: () => new Uint8Array(3309) }),
    });
  } catch (error) {
    rejected = error instanceof Error && error.message.includes("did not verify");
  }
  assert(rejected, "invalid opaque signer result accepted");
});

