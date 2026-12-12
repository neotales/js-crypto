import assert from "node:assert/strict";
import test from "node:test";
import { decodePem, encodePem, validateDer } from "./pem.ts";
import { OIDS } from "./oids.ts";

const der = Uint8Array.from([0x30, 0x03, 0x02, 0x01, 0x01]);
const pem = "-----BEGIN PUBLIC DATA-----\n" + btoa(String.fromCharCode(...der)) + "\n-----END PUBLIC DATA-----";

test("decodePem: returns label, DER and source offsets for one block", () => {
  const block = decodePem(pem);
  assert.equal(block.label, "PUBLIC DATA");
  assert.deepEqual(block.der, der);
  assert.equal(pem.slice(block.labelStart, block.labelStart + block.label.length), block.label);
  assert.equal(pem.slice(block.payloadStart, block.payloadEnd).trim(), "MAMCAQE=");
  const crlf = pem.replaceAll("\n", "\r\n");
  const crlfBlock = decodePem(crlf);
  assert.equal(crlf.slice(crlfBlock.labelStart, crlfBlock.labelStart + crlfBlock.label.length), crlfBlock.label);
  assert.equal(crlf.slice(crlfBlock.payloadStart, crlfBlock.payloadEnd), "MAMCAQE=");
});

test("encodePem: round-trips a complete public-data PEM block", () => {
  const encoded = encodePem("PUBLIC DATA", der);
  assert.equal(encoded, pem);
  assert.deepEqual(decodePem(encoded).der, der);
  assert.throws(() => encodePem("public data", der));
});

test("decodePem: rejects mismatched labels, malformed padding, and trailing blocks", () => {
  assert.throws(() => decodePem(pem.replace("END PUBLIC DATA", "END CERTIFICATE")));
  assert.throws(() => decodePem(pem.replace("MAMCAQE=", "MAMCAQ=")));
  assert.throws(() => decodePem(`${pem}\n${pem}`));
  assert.throws(() => decodePem(pem.replace("\nMAMCAQE=", " MAMCAQE=")));
});

test("decodePem: enforces decoded byte bound including exact boundary", () => {
  assert.deepEqual(decodePem(pem, { maxBytes: der.length }).der, der);
  assert.throws(() => decodePem(pem, { maxBytes: der.length - 1 }), RangeError);
});

test("validateDer: rejects malformed length/value framing and returns a copy", () => {
  assert.deepEqual(validateDer(der), der);
  for (const invalid of [
    Uint8Array.from([...der, 0]),
    Uint8Array.from([0x30, 0x81, 0x03, 0x02, 0x01, 0x01]),
    Uint8Array.from([0x02, 0x02, 0x00, 0x01]),
    Uint8Array.from([0x30, 0x03, 0x02, 0x02, 0x01]),
  ]) assert.throws(() => validateDer(invalid));
  assert.notEqual(validateDer(der), der);
});

test("validateDer: bounds nesting and copies Buffer-like input", async () => {
  let nested = Uint8Array.from([0x05, 0x00]);
  for (let depth = 0; depth < 66; depth++) {
    const length = nested.length;
    const header = length < 128 ? [length] : length <= 0xff ? [0x81, length] : [0x82, length >> 8, length & 0xff];
    nested = Uint8Array.from([0x30, ...header, ...nested]);
  }
  assert.throws(() => validateDer(nested), /nesting/);
  const globals = globalThis as unknown as { Buffer?: { from(bytes: Uint8Array): Uint8Array } };
  if (globals.Buffer) {
    const source = globals.Buffer.from(der);
    const copy = validateDer(source);
    copy[0] = 0;
    assert.equal(source[0], der[0]);
  }
});

test("oids: exposes stable named public-data identifiers", () => {
  assert.equal(OIDS.ed25519, "1.3.101.112");
  assert.equal(OIDS.subjectAlternativeName, "2.5.29.17");
  assert.equal(OIDS.mlDsa87, "2.16.840.1.101.3.4.3.19");
  assert.equal(OIDS.mlKem1024, "2.16.840.1.101.3.4.4.3");
  assert.equal(OIDS.extendedKeyUsage, "2.5.29.37");
  assert.equal(OIDS.windowsUpdate, "1.3.6.1.4.1.311.76.6.1");
});
