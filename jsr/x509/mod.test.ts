import {
  certificateSha256,
  certificateToDer,
  certificateToPem,
  parseCertificate,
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
