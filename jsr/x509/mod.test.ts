import {
  certificateSha256,
  certificateToDer,
  certificateToPem,
  createCertificateAuthority,
  createCertificateRequest,
  generateSyntheticKeyPair,
  issueCertificateFromRequest,
  inspectCertificateExtensions,
  issueCertificate,
  parseCertificate,
  verifyCertificateRequest,
  verifyCertificateSignature,
} from "./mod.ts";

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
  });
  assert(authority.keys.privateKey.extractable === false, "CA private key is extractable");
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
  assert(await verifyCertificateSignature(intermediate.certificate, root.certificate), "Intermediate signature failed");
  assert(intermediate.certificate.notAfter <= root.certificate.notAfter, "Default leaf/CA validity exceeds issuer");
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

Deno.test("supports Ed25519 issuance when the active Web Crypto provider supports it", async () => {
  const authority = await createCertificateAuthority({
    subject: "CN=Ed25519 synthetic CA",
    algorithm: "Ed25519",
    validityMs: 24 * 60 * 60 * 1000,
  });
  const leafKeys = await generateSyntheticKeyPair({ algorithm: "ECDSA-P384" });
  const leaf = await issueCertificate(authority.certificate, authority.keys.privateKey, {
    subject: "CN=Ed25519 signer and P-384 subject",
    publicKey: leafKeys.publicKey,
    validityMs: 60 * 60 * 1000,
  });
  assert(!leaf.keys, "Caller-provided public key unexpectedly returned generated keys");
  assert(await verifyCertificateSignature(leaf.certificate, authority.certificate), "Ed25519 signature failed");
});
