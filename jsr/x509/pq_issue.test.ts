import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 as kem768 } from "@noble/post-quantum/ml-kem.js";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import {
  AlgorithmIdentifier,
  AttributeTypeAndValue,
  AttributeValue,
  BasicConstraints,
  Certificate,
  Extensions,
  KeyUsage,
  KeyUsageFlags,
  Name,
  RelativeDistinguishedName,
  SubjectPublicKeyInfo,
} from "@peculiar/asn1-x509";
import {
  issuePqCertificate,
  issuePqCertificateFromIssuer,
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

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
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

test("verifies and encodes one signature snapshot across the asynchronous verifier boundary", async () => {
  const keys = ml_dsa65.keygen(new Uint8Array(32).fill(14));
  class ReusedSignature extends Uint8Array {
    changed = false;

    override [Symbol.iterator](): ArrayIterator<number> {
      this.mutateAfterCopy();
      return super[Symbol.iterator]();
    }

    override slice(start?: number, end?: number): ReusedSignature {
      this.mutateAfterCopy();
      return super.slice(start, end) as ReusedSignature;
    }

    private mutateAfterCopy(): void {
      if (this.changed) return;
      this.changed = true;
      queueMicrotask(() => this.fill(0));
    }
  }
  let providerSignature = new ReusedSignature();
  const signer = {
    ...signerFor(keys),
    sign: (message: Uint8Array) => {
      providerSignature = new ReusedSignature(ml_dsa65.sign(message, keys.secretKey));
      return providerSignature;
    },
  };
  const der = await issuePqCertificate(baseOptions(signer));
  const parsed = parsePqCertificate(der);
  assert(await verifyPqCertificateSignature(parsed, "mldsa65", keys.publicKey), "encoded signature differs from verified snapshot");
  assert(parsed.signature.some((byte) => byte !== 0), "provider-owned signature buffer mutation changed returned certificate");
});

test("snapshots validity, names, SPKIs, and signer semantics before awaiting a provider", async () => {
  const keys = ml_dsa65.keygen(new Uint8Array(32).fill(15));
  const options = baseOptions(signerFor(keys));
  const originalNotBefore = options.notBefore.getTime();
  const originalTbs: Uint8Array[] = [];
  let signer: PqCertificateSigner;
  signer = {
    ...options.signer,
    sign: async (message) => {
      originalTbs.push(message.slice());
      await Promise.resolve();
      options.notBefore.setUTCFullYear(2040);
      options.issuerName.fill(0);
      options.subjectName.fill(0);
      options.subjectPublicKeyInfo.fill(0);
      signer.algorithm = "mldsa87";
      signer.publicKeyInfo.fill(0);
      return ml_dsa65.sign(message, keys.secretKey);
    },
  };
  const der = await issuePqCertificate({ ...options, signer });
  const parsed = parsePqCertificate(der);
  assert(parsed.signatureAlgorithm === "mldsa65", "provider mutation changed the captured issuer algorithm");
  assert(await verifyPqCertificateSignature(parsed, "mldsa65", keys.publicKey), "mutated provider inputs changed signed certificate bytes");
  const encodedTbs = parsed.tbsCertificate;
  assert(
    originalTbs.length === 1 && encodedTbs.length === originalTbs[0].length &&
      encodedTbs.every((byte, index) => byte === originalTbs[0][index]),
    "returned TBS differs from bytes supplied to provider",
  );
  const certificate = AsnConvert.parse(der, Certificate);
  assert(certificate.tbsCertificate.validity.notBefore.getTime().getTime() === originalNotBefore, "caller mutation changed encoded validity");
});

test("rejects oversized serial, Name, and SPKI before invoking the signer", async () => {
  const keys = ml_dsa65.keygen(new Uint8Array(32).fill(16));
  const signer = signerFor(keys);
  let signCalls = 0;
  const countedSigner = { ...signer, sign: (message: Uint8Array) => {
    signCalls++;
    return signer.sign(message);
  } };
  const options = baseOptions(countedSigner);
  for (const invalid of [
    { serialNumber: 1n << 159n },
    { issuerName: new Uint8Array(16 * 1024 + 1) },
    { subjectName: new Uint8Array(16 * 1024 + 1) },
    { subjectPublicKeyInfo: new Uint8Array(4 * 1024 + 1) },
    { signer: { ...countedSigner, publicKeyInfo: new Uint8Array(4 * 1024 + 1) } },
  ]) {
    let rejected = false;
    try {
      await issuePqCertificate({ ...options, ...invalid });
    } catch (error) {
      rejected = error instanceof TypeError || error instanceof RangeError;
    }
    assert(rejected, "oversized encoded input was not rejected");
  }
  assert(signCalls === 0, "oversized input reached the opaque signer");
});

test("preserves provider rejections and distinguishes signature-length errors", async () => {
  const keys = ml_dsa65.keygen(new Uint8Array(32).fill(17));
  const providerError = new Error("synthetic provider failure");
  let propagated = false;
  try {
    await issuePqCertificate({
      ...baseOptions(signerFor(keys)),
      signer: { ...signerFor(keys), sign: async () => { throw providerError; } },
    });
  } catch (error) {
    propagated = error === providerError;
  }
  assert(propagated, "provider rejection was swallowed or replaced");

  let lengthRejected = false;
  try {
    await issuePqCertificate({
      ...baseOptions({ ...signerFor(keys), sign: () => new Uint8Array(1) }),
    });
  } catch (error) {
    lengthRejected = error instanceof TypeError && error.message.includes("must be 3309 bytes");
  }
  assert(lengthRejected, "incorrect signature length did not produce the documented TypeError");
});
test("issuer-aware issuance enforces CA authority, key binding, validity, and path limits", async () => {
  const caKeys = ml_dsa65.keygen(new Uint8Array(32).fill(20));
  const caSigner = signerFor(caKeys);
  const caSubjectKeys = ml_dsa65.keygen(new Uint8Array(32).fill(21));
  const issuerSigner = signerFor(caSubjectKeys);
  const issuerName = name("Synthetic bounded PQ issuer");
  const issuerCertificate = await issuePqCertificate({
    ...baseOptions(caSigner, "mldsa65", spki(PQ_OIDS.mldsa65, caSubjectKeys.publicKey)),
    issuerName,
    subjectName: issuerName,
    notBefore: new Date("2020-01-01T00:00:00Z"),
    notAfter: new Date("2040-01-01T00:00:00Z"),
    isCertificateAuthority: true,
    pathLength: 1,
  });
  const childOptions = {
    ...baseOptions(issuerSigner),
    notBefore: new Date("2026-03-01T00:00:00Z"),
    notAfter: new Date("2030-11-01T00:00:00Z"),
    now: new Date("2026-06-01T00:00:00Z"),
    issuerCertificate,
  };
  const child = await issuePqCertificateFromIssuer(childOptions);
  const childParsed = parsePqCertificate(child);
  assert(childParsed.signatureAlgorithm === "mldsa65", "issuer-aware signing algorithm changed");
  assert(childParsed.subjectPublicKeyAlgorithm === "mlkem768", "ML-KEM subject was not preserved");
  assert(
    await verifyPqCertificateSignature(childParsed, "mldsa65", caSubjectKeys.publicKey),
    "issuer-aware signature did not verify with the issuer subject key",
  );
  const childCertificate = AsnConvert.parse(child, Certificate);
  assert(
    bytesEqual(new Uint8Array(AsnConvert.serialize(childCertificate.tbsCertificate.issuer)), issuerName),
    "issuer Name was not taken from the supplied issuer certificate",
  );

  const childCaKeys = ml_dsa65.keygen(new Uint8Array(32).fill(22));
  const childCa = await issuePqCertificateFromIssuer({
    ...baseOptions(issuerSigner, "mldsa65", spki(PQ_OIDS.mldsa65, childCaKeys.publicKey)),
    issuerCertificate,
    now: new Date("2026-06-01T00:00:00Z"),
    notBefore: new Date("2026-03-01T00:00:00Z"),
    notAfter: new Date("2030-11-01T00:00:00Z"),
    isCertificateAuthority: true,
    pathLength: 0,
  });
  assert(parsePqCertificate(childCa).subjectPublicKeyAlgorithm === "mldsa65", "permitted subordinate CA was rejected");

  const reject = async (change: Record<string, unknown>, message: string): Promise<void> => {
    let rejected = false;
    try {
      await issuePqCertificateFromIssuer({ ...childOptions, ...change } as typeof childOptions);
    } catch (error) {
      rejected = error instanceof TypeError;
    }
    assert(rejected, message);
  };
  await reject({ notAfter: new Date("2041-01-01T00:00:00Z") }, "child validity beyond issuer was accepted");
  await reject({ signer: { ...issuerSigner, publicKeyInfo: spki(PQ_OIDS.mldsa65, caKeys.publicKey) } }, "mismatched signer SPKI accepted");
  await reject({ now: new Date("2041-01-01T00:00:00Z") }, "expired issuer accepted");
  await reject({ issuerCertificate: new Uint8Array(128 * 1024 + 1) }, "oversized issuer certificate was accepted");

  let pathRejected = false;
  try {
    await issuePqCertificateFromIssuer({
      ...baseOptions(issuerSigner, "mldsa65", spki(PQ_OIDS.mldsa65, childCaKeys.publicKey)),
      issuerCertificate,
      now: new Date("2026-06-01T00:00:00Z"),
      notBefore: new Date("2026-03-01T00:00:00Z"),
      notAfter: new Date("2030-11-01T00:00:00Z"),
      isCertificateAuthority: true,
      pathLength: 1,
    });
  } catch (error) {
    pathRejected = error instanceof TypeError && error.message.includes("pathLength");
  }
  assert(pathRejected, "subordinate CA pathLength beyond issuer authority was accepted");

  const nonCaCertificate = await issuePqCertificate({
    ...baseOptions(caSigner, "mldsa65", spki(PQ_OIDS.mldsa65, caSubjectKeys.publicKey)),
    issuerName,
    subjectName: issuerName,
    notBefore: new Date("2020-01-01T00:00:00Z"),
    notAfter: new Date("2040-01-01T00:00:00Z"),
  });
  await reject({ issuerCertificate: nonCaCertificate }, "non-CA issuer was authorized");

  const alterIssuerExtensions = (mutate: (extensions: Extensions) => void): Uint8Array => {
    const parsed = AsnConvert.parse(issuerCertificate, Certificate);
    const extensions = parsed.tbsCertificate.extensions!;
    mutate(extensions);
    return new Uint8Array(AsnConvert.serialize(parsed));
  };
  const noKeyUsage = alterIssuerExtensions((extensions) => {
    const index = extensions.findIndex((extension) => extension.extnID === "2.5.29.15");
    extensions.splice(index, 1);
  });
  await reject({ issuerCertificate: noKeyUsage }, "issuer without KeyUsage was authorized");
  const nonCriticalConstraints = alterIssuerExtensions((extensions) => {
    const extension = extensions.find((item) => item.extnID === "2.5.29.19")!;
    extension.critical = false;
  });
  await reject({ issuerCertificate: nonCriticalConstraints }, "issuer with noncritical BasicConstraints was authorized");
  const nonCriticalKeyUsage = alterIssuerExtensions((extensions) => {
    const extension = extensions.find((item) => item.extnID === "2.5.29.15")!;
    extension.critical = false;
  });
  await reject({ issuerCertificate: nonCriticalKeyUsage }, "issuer with noncritical KeyUsage was authorized");
  const noKeyCertSign = alterIssuerExtensions((extensions) => {
    const extension = extensions.find((item) => item.extnID === "2.5.29.15")!;
    extension.extnValue = new OctetString(AsnConvert.serialize(new KeyUsage(KeyUsageFlags.digitalSignature)));
  });
  await reject({ issuerCertificate: noKeyCertSign }, "issuer without keyCertSign was authorized");
});
