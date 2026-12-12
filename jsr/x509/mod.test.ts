import {
  certificateSha256,
  certificateToDer,
  certificateToPem,
  createCertificateAuthority,
  createCertificateRequest,
  generateSyntheticKeyPair as generateKeyPair,
  issueCertificateFromRequest,
  inspectCertificateExtensions,
  issueCertificate,
  parseCertificate,
  verifyCertificateRequest,
  verifyCertificateSignature,
} from "./mod.ts";
import { BasicConstraintsExtension, KeyUsagesExtension } from "@peculiar/x509";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function equal<T>(actual: T, expected: T): void {
  assert(actual === expected, `Expected ${String(expected)}, got ${String(actual)}`);
}

function bytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  assert(actual.length === expected.length &&
    actual.every((byte, index) => byte === expected[index]), "Byte arrays differ");
}

const pem = `-----BEGIN CERTIFICATE-----
MIIDKDCCAhCgAwIBAgIUeQ3ERu3J15e1+Ufg4bvdBkXvmJwwDQYJKoZIhvcNAQEL
BQAwNDEaMBgGA1UEAwwRc3ludGhldGljLmV4YW1wbGUxFjAUBgNVBAoMDU5lb3Rh
bGVzIFRlc3QwHhcNMjYxMjEyMDcwMTUyWhcNMjYxMjE0MDcwMTUyWjA0MRowGAYD
VQQDDBFzeW50aGV0aWMuZXhhbXBsZTEWMBQGA1UECgwNTmVvdGFsZXMgVGVzdDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKaE7ODCYFLbGgTdl7vYd6Jm
v00ajws71Yxjii4j3T5dCjaKWlOYQfa0cyOhxlhOEbeSJyGBaMUeYTtYSxsaL4sQ
4TnaJbVA3CDVxo7c+zPVohoCCsLXYzSB5waKgwTiUByH72seNZNrIBQxl6H6JcGg
P/jKPMURx+vs/MlMWmXSlvQufgFZ/omPKbtue5S7c4oxWDcmJGzl+IGIrrS9mBTN
Z1Zf0D/2a8pGZff1CrG4zSctVvVx9ZAVUZZlcoDl2ZYWDXi8UOtzzPfchb9UhD6g
ZjfZZ4A+MMzF+I39Cq8ex4U47hRmqcsUAtudNzXGF6+VwKG8UpipBT47CEGKRhEC
AwEAAaMyMDAwHQYDVR0OBBYEFJcR1/hFuaX+ZC3gqG2aKq+L+FE/MA8GA1UdEwEB
/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAAZgynCu3+sIZTG5LVMZKrEotCb8
RBPaddeTeHmkCJMepPbQLaUaYK2LlGk3aPCKf35ajzuyO5y2iCPRH6CUs/LqWY8F
RhFriX4Y2RSWXoe7dYqCwbxJRYz7sADoEBG8dbeLo2t46/gTy0sHUDjpLoLja2U2
f7Y4v7G09QfiZp3jXHjGLU4YQav97eOPVPgEqLPzZh30sdH0ldtZpJqVyyRxeF6t
zZBpe0iukDCShbZWFCsgVBDt8S81I5bFKguaMpaz5IIgumX8xXOHx/T/hqbLx4Zp
ITOA7jVBeLT7EbAW3eOALsXrf7RnZsaEpEYDBlgeB7M7Ot3Ch2KlItYQekU=
-----END CERTIFICATE-----`;
const der = certificateToDer(pem);

Deno.test("reads public certificate fields from PEM and DER", () => {
  const fromPem = parseCertificate(pem);
  const fromDer = parseCertificate(der);
  equal(fromPem.subject, fromDer.subject);
  assert(/CN=synthetic\.example/.test(fromPem.subject), "Subject was not parsed");
  equal(fromPem.issuer, fromDer.issuer);
  assert(/^[0-9a-f]+$/i.test(fromPem.serialNumber), "Serial number is not hexadecimal");
  assert(fromPem.notAfter > fromPem.notBefore, "Validity interval is not ordered");
  assert(fromPem.signatureAlgorithm.length > 0, "Signature algorithm is empty");
});

Deno.test("round-trips DER and PEM encodings", () => {
  bytesEqual(certificateToDer(pem), der);
  bytesEqual(certificateToDer(certificateToPem(der)), der);
  assert(/BEGIN CERTIFICATE/.test(certificateToPem(der)), "PEM marker missing");
});

Deno.test("accepts a Uint8Array subarray without widening its input", () => {
  const wrapped = Uint8Array.from([0xde, 0xad, ...der, 0xbe]);
  const subarray = wrapped.subarray(2, 2 + der.length);
  equal(parseCertificate(subarray).subject, parseCertificate(pem).subject);
  bytesEqual(certificateToDer(subarray), der);
});

Deno.test("computes a stable digest of the encoded certificate", async () => {
  const digest = await certificateSha256(der);
  assert(/^[0-9a-f]{64}$/.test(digest), "Digest is not lowercase SHA-256 hex");
  equal(digest, await certificateSha256(pem));
});

Deno.test("rejects malformed certificate input", () => {
  let pemRejected = false;
  let derRejected = false;
  try {
    parseCertificate("not a certificate");
  } catch {
    pemRejected = true;
  }
  try {
    parseCertificate(Uint8Array.from([...der, 0x00]));
  } catch {
    derRejected = true;
  }
  assert(pemRejected && derRejected, "Malformed certificate input was accepted");
});

Deno.test("creates a constrained synthetic CA and issues a verifiable leaf", async () => {
  const authority = await createCertificateAuthority({
    subject: "CN=synthetic.test CA",
    pathLength: 0,
    validityMs: 24 * 60 * 60 * 1000,
    dnsNames: ["ca.synthetic.test"],
    extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
  });
  assert(authority.keys.privateKey.extractable === false, "CA private key is extractable");
  const authorityExtensions = inspectCertificateExtensions(authority.certificate);
  assert(authorityExtensions.some(({ subjectAlternativeNames }) =>
    subjectAlternativeNames?.some(({ value }) => value === "ca.synthetic.test")), "Root CA SAN was discarded");
  assert(authorityExtensions.some(({ extendedKeyUsages }) =>
    extendedKeyUsages?.includes("1.3.6.1.5.5.7.3.1")), "Root CA EKU was discarded");
  const leaf = await issueCertificate(authority.certificate, authority.keys.privateKey, {
    subject: "CN=service.synthetic.test",
    dnsNames: ["service.synthetic.test"],
    ipAddresses: ["127.0.0.1"],
    extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
    validityMs: 60 * 60 * 1000,
  });
  assert(leaf.keys?.privateKey.extractable === false, "Generated leaf key is extractable or missing");
  assert(await verifyCertificateSignature(leaf.certificate, authority.certificate), "Leaf signature failed");
  assert(!await verifyCertificateSignature(leaf.certificate, leaf.certificate), "Leaf verified under wrong issuer");
  const extensions = inspectCertificateExtensions(leaf.certificate);
  const san = extensions.find(({ oid }) => oid === "2.5.29.17");
  assert(san?.subjectAlternativeNames?.some(({ value }) => value === "service.synthetic.test"), "SAN value missing");
  assert(extensions.some(({ keyUsages }) => keyUsages?.includes("digitalSignature")), "Key usage value missing");
  assert(extensions.some(({ extendedKeyUsages }) => extendedKeyUsages?.includes("1.3.6.1.5.5.7.3.1")), "EKU value missing");
});

Deno.test("creates a signed synthetic CSR with a nonextractable key", async () => {
  const { request, keys } = await createCertificateRequest({
    subject: "CN=request.synthetic.test",
    dnsNames: ["request.synthetic.test"],
  });
  assert(keys.privateKey.extractable === false, "CSR private key is extractable");
  assert(await verifyCertificateRequest(request), "CSR proof-of-possession signature failed");
  const authority = await createCertificateAuthority({ subject: "CN=CSR test CA", validityMs: 24 * 60 * 60 * 1000 });
  const issued = await issueCertificateFromRequest(authority.certificate, authority.keys.privateKey, request, {
    subject: "CN=approved.synthetic.test",
    dnsNames: ["approved.synthetic.test"],
    validityMs: 60 * 60 * 1000,
  });
  assert(issued.certificate.subject.includes("approved.synthetic.test"), "CSR subject was incorrectly trusted");
  assert(!inspectCertificateExtensions(issued.certificate).some(({ subjectAlternativeNames }) =>
    subjectAlternativeNames?.some(({ value }) => value === "request.synthetic.test")), "Unapproved CSR SAN was copied");
  assert(await verifyCertificateSignature(issued.certificate, authority.certificate), "CSR-issued signature failed");
});

Deno.test("issues an intermediate CA and caps implicit validity to its issuer", async () => {
  const root = await createCertificateAuthority({
    subject: "CN=short-lived root",
    pathLength: 1,
    validityMs: 60 * 60 * 1000,
  });
  const intermediate = await issueCertificate(root.certificate, root.keys.privateKey, {
    subject: "CN=intermediate",
    isCertificateAuthority: true,
    pathLength: 0,
  });
  const intermediateExtensions = inspectCertificateExtensions(intermediate.certificate);
  const basicConstraints = intermediateExtensions.find(({ oid }) => oid === "2.5.29.19");
  assert(basicConstraints?.critical, "Intermediate CA basic constraints are not critical");
  assert(await verifyCertificateSignature(intermediate.certificate, root.certificate), "Intermediate signature failed");
  assert(intermediate.certificate.notAfter <= root.certificate.notAfter, "Default leaf/CA validity exceeds issuer");
});

Deno.test("preserves requested extensions on intermediate certificates and forbids leaf path length", async () => {
  const root = await createCertificateAuthority({
    subject: "CN=extension root",
    pathLength: 1,
    validityMs: 24 * 60 * 60 * 1000,
  });
  const intermediate = await issueCertificate(root.certificate, root.keys.privateKey, {
    subject: "CN=extension intermediate",
    isCertificateAuthority: true,
    pathLength: 0,
    dnsNames: ["ca.synthetic.test"],
    extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
    validityMs: 60 * 60 * 1000,
  });
  const details = inspectCertificateExtensions(intermediate.certificate);
  assert(details.some(({ critical, oid }) => oid === "2.5.29.19" && critical), "CA basic constraints must be critical");
  assert(details.some(({ subjectAlternativeNames }) =>
    subjectAlternativeNames?.some(({ value }) => value === "ca.synthetic.test")), "CA SAN was discarded");
  assert(details.some(({ extendedKeyUsages }) =>
    extendedKeyUsages?.includes("1.3.6.1.5.5.7.3.1")), "CA EKU was discarded");
  let rejected = false;
  try {
    await issueCertificate(root.certificate, root.keys.privateKey, {
      subject: "CN=invalid leaf",
      pathLength: 0,
    });
  } catch (error) {
    rejected = error instanceof TypeError && error.message.includes("pathLength");
  }
  assert(rejected, "A leaf certificate accepted pathLength");
  let keyCertSignRejected = false;
  try {
    await issueCertificate(root.certificate, root.keys.privateKey, {
      subject: "CN=invalid signing leaf",
      keyUsages: 32,
    });
  } catch (error) {
    keyCertSignRejected = error instanceof TypeError && error.message.includes("keyCertSign");
  }
  assert(keyCertSignRejected, "A leaf certificate accepted keyCertSign usage");
});

Deno.test("encodes AIA, policy OIDs, and custom DER extensions in certificate and CSR", async () => {
  const options = {
    subject: "CN=extensions.synthetic.test",
    ocspUrls: ["http://ocsp.synthetic.test/status"],
    caIssuerUrls: ["http://ca.synthetic.test/issuer.der"],
    certificatePolicies: ["1.3.6.1.4.1.55555.1"],
    extraExtensions: [{
      oid: "1.3.6.1.4.1.55555.2",
      critical: true,
      value: Uint8Array.of(0x04, 0x03, 0x61, 0x62, 0x63),
    }],
  };
  const authority = await createCertificateAuthority({ ...options, validityMs: 60 * 60 * 1000 });
  const certificateExtensions = inspectCertificateExtensions(authority.certificate);
  assert(certificateExtensions.some(({ oid }) => oid === "1.3.6.1.5.5.7.1.1"), "AIA extension missing");
  assert(certificateExtensions.some(({ oid }) => oid === "2.5.29.32"), "Certificate policies extension missing");
  assert(certificateExtensions.some(({ oid, critical }) => oid === "1.3.6.1.4.1.55555.2" && critical), "Custom critical extension missing");
  const { request } = await createCertificateRequest(options);
  assert(await verifyCertificateRequest(request), "CSR signature failed");
  assert(request.toString("pem").includes("CERTIFICATE REQUEST"), "CSR PEM could not be exported");
});

Deno.test("rejects reserved, duplicate, malformed, and oversized extension inputs", async () => {
  const base = { subject: "CN=invalid.extensions.synthetic.test" };
  const attempts: Array<() => Promise<unknown>> = [
    () => createCertificateAuthority({ ...base, extraExtensions: [{ oid: "2.5.29.17", value: Uint8Array.of(0x05, 0x00) }] }),
    () => createCertificateAuthority({ ...base, extraExtensions: [
      { oid: "1.3.6.1.4.1.55555.4", value: Uint8Array.of(0x05, 0x00) },
      { oid: "1.3.6.1.4.1.55555.4", value: Uint8Array.of(0x05, 0x00) },
    ] }),
    () => createCertificateAuthority({ ...base, certificatePolicies: ["1.40.1"] }),
    () => createCertificateAuthority({ ...base, certificatePolicies: ["1.3.6.1.4.1.1", "1.3.6.1.4.1.1"] }),
    () => createCertificateAuthority({ ...base, ocspUrls: [""] }),
    () => createCertificateAuthority({ ...base, ocspUrls: ["http://ocsp.synthetic.test/a b"] }),
    () => createCertificateAuthority({ ...base, caIssuerUrls: ["not-an-absolute-uri"] }),
    () => createCertificateAuthority({ ...base, extraExtensions: [{ oid: "1.3.6.1.4.1.55555.5", value: Uint8Array.of(0x04, 0x01, 0x61, 0x00) }] }),
    () => createCertificateAuthority({ ...base, extraExtensions: [{
      oid: "1.3.6.1.4.1.55555.6",
      value: new Uint8Array(1024 * 1024 + 1),
    }] }),
    () => createCertificateAuthority({ ...base, extraExtensions: [7, 8, 9].map((arc) => ({
      oid: `1.3.6.1.4.1.55555.${arc}`,
      value: new Uint8Array(700 * 1024),
    })) }),
  ];
  for (const attempt of attempts) {
    let rejected = false;
    try {
      await attempt();
    } catch {
      rejected = true;
    }
    assert(rejected, "Invalid extension input was accepted");
  }
});

Deno.test("snapshots CA, CSR, and issuance options before asynchronous work", async () => {
  const caOptions = {
    subject: "CN=snapshot root",
    pathLength: 1,
    keyUsages: 32,
    validityMs: 24 * 60 * 60 * 1000,
  };
  const rootPromise = createCertificateAuthority(caOptions);
  caOptions.subject = "CN=mutated root";
  caOptions.pathLength = 0;
  caOptions.keyUsages = 1;
  const root = await rootPromise;
  equal(root.certificate.subject, "CN=snapshot root");
  equal(root.certificate.getExtension(BasicConstraintsExtension)?.pathLength, 1);
  assert((root.certificate.getExtension(KeyUsagesExtension)!.usages & 32) !== 0, "CA key usage changed after invocation");

  const dnsNames = ["before.synthetic.test"];
  const customValue = Uint8Array.of(0x04, 0x03, 0x6f, 0x6c, 0x64);
  const csrOptions = {
    subject: "CN=snapshot CSR",
    dnsNames,
    keyUsages: 1,
    ocspUrls: ["http://ocsp.before.synthetic.test/status"],
    extraExtensions: [{ oid: "1.3.6.1.4.1.55555.30", value: customValue }],
  };
  const csrPromise = createCertificateRequest(csrOptions);
  dnsNames[0] = "after.synthetic.test";
  csrOptions.ocspUrls[0] = "http://ocsp.after.synthetic.test/status";
  customValue.fill(0);
  const csr = await csrPromise;
  assert(csr.request.extensions.some(({ type }) => type === "2.5.29.17"), "Snapshot CSR SAN missing");
  const csrAia = csr.request.getExtension("1.3.6.1.5.5.7.1.1");
  assert(csrAia !== null, "Snapshot CSR AIA missing");
  const csrAiaText = new TextDecoder().decode(csrAia.value);
  assert(csrAiaText.includes("ocsp.before.synthetic.test"), "CSR AIA changed after invocation");
  assert(!csrAiaText.includes("ocsp.after.synthetic.test"), "CSR observed a post-invocation AIA mutation");
  const csrCustom = csr.request.getExtension("1.3.6.1.4.1.55555.30");
  assert(csrCustom !== null, "Snapshot CSR custom extension missing");
  bytesEqual(new Uint8Array(csrCustom.value), Uint8Array.of(0x04, 0x03, 0x6f, 0x6c, 0x64));

  const requestForIssue = await createCertificateRequest({ subject: "CN=proof.synthetic.test" });
  const issueOptions = {
    subject: "CN=snapshot issued CA",
    isCertificateAuthority: true,
    pathLength: 0,
    keyUsages: 32,
    validityMs: 60 * 60 * 1000,
  };
  const issuedPromise = issueCertificateFromRequest(
    root.certificate,
    root.keys.privateKey,
    requestForIssue.request,
    issueOptions,
  );
  issueOptions.subject = "CN=mutated issued CA";
  issueOptions.pathLength = 1;
  issueOptions.keyUsages = 1;
  const issued = await issuedPromise;
  equal(issued.certificate.subject, "CN=snapshot issued CA");
  equal(issued.certificate.getExtension(BasicConstraintsExtension)?.pathLength, 0);
  assert((issued.certificate.getExtension(KeyUsagesExtension)!.usages & 32) !== 0, "CSR-issued CA key usage changed after proof await");
});

Deno.test("defaults an RSA issuer to an RSA leaf key and preserves the returned keypair contract", async () => {
  const authority = await createCertificateAuthority({
    subject: "CN=RSA synthetic CA",
    algorithm: "RSA",
    validityMs: 24 * 60 * 60 * 1000,
  });
  const issued = await issueCertificate(authority.certificate, authority.keys.privateKey, {
    subject: "CN=RSA synthetic leaf",
    validityMs: 60 * 60 * 1000,
  });
  assert(issued.certificate instanceof Object, "Certificate was not returned");
  assert(issued.keys?.privateKey.algorithm.name === "RSASSA-PKCS1-v1_5", "RSA issuer default did not generate an RSA subject key");
  assert(issued.keys.privateKey.extractable === false, "Returned RSA private key is extractable");
  assert(await verifyCertificateSignature(issued.certificate, authority.certificate), "RSA issuer signature failed");
});

Deno.test("bounds subject and extension values before encoding", async () => {
  const excessiveSubject = "x".repeat(4097);
  let subjectRejected = false;
  try {
    await createCertificateAuthority({ subject: excessiveSubject });
  } catch (error) {
    subjectRejected = error instanceof RangeError;
  }
  let sanRejected = false;
  try {
    await createCertificateAuthority({
      subject: "CN=bounded",
      dnsNames: Array.from({ length: 101 }, (_, index) => `host-${index}.synthetic.test`),
    });
  } catch (error) {
    sanRejected = error instanceof RangeError;
  }
  let ekuRejected = false;
  try {
    await createCertificateAuthority({
      subject: "CN=bounded",
      extendedKeyUsages: ["not-an-oid"],
    });
  } catch (error) {
    ekuRejected = error instanceof TypeError;
  }
  assert(subjectRejected && sanRejected && ekuRejected, "A subject or extension limit was not enforced");
});

Deno.test("refuses certificate validity beyond the supported limit", async () => {
  let rejected = false;
  try {
    await createCertificateAuthority({
      subject: "CN=too-long.synthetic.test",
      validityMs: 399 * 24 * 60 * 60 * 1000,
    });
  } catch (error) {
    rejected = error instanceof RangeError;
  }
  assert(rejected, "Overlong certificate validity was accepted");
});

Deno.test("supports optional key algorithms when the active Web Crypto provider permits them", async (t) => {
  const algorithms = ["Ed25519", "ECDSA-P384", "ECDSA-P521"] as const;
  for (const algorithm of algorithms) {
    let supported = true;
    try {
      await generateKeyPair({ algorithm });
    } catch (error) {
      if (error instanceof DOMException && error.name === "NotSupportedError") {
        supported = false;
        assert(error.message.includes(algorithm), "Unsupported algorithm error does not name algorithm");
      } else {
        throw error;
      }
    }
    await t.step({
      name: `algorithm ${algorithm}${supported ? "" : " unsupported by this provider"}`,
      ignore: !supported,
      fn: async () => {
        const authority = await createCertificateAuthority({
          subject: `CN=${algorithm} synthetic CA`,
          algorithm,
          validityMs: 24 * 60 * 60 * 1000,
        });
        const issued = await issueCertificate(authority.certificate, authority.keys.privateKey, {
          subject: `CN=${algorithm} synthetic leaf`,
          validityMs: 60 * 60 * 1000,
        });
        assert(issued.keys?.privateKey.extractable === false, "Generated key is missing or extractable");
        assert(await verifyCertificateSignature(issued.certificate, authority.certificate), `${algorithm} signature failed`);
      },
    });
  }
});
