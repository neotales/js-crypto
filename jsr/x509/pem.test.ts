import assert from "node:assert/strict";
import test from "node:test";
import { decodePem, validateDer } from "./pem.ts";
import { OIDS } from "./oids.ts";

const der = Uint8Array.from([0x30, 0x03, 0x02, 0x01, 0x01]);
const pem = "-----BEGIN PUBLIC DATA-----\n" + btoa(String.fromCharCode(...der)) + "\n-----END PUBLIC DATA-----";

test("decodePem: returns label, DER and source offsets for one block", () => {
  const block = decodePem(pem);
  assert.equal(block.label, "PUBLIC DATA");
  assert.deepEqual(block.der, der);
  assert.equal(pem.slice(block.labelStart, block.labelStart + block.label.length), block.label);
  assert.equal(pem.slice(block.payloadStart, block.payloadEnd).trim(), "MAMCAQE=");
});

test("decodePem: rejects mismatched labels, malformed padding, and trailing blocks", () => {
  assert.throws(() => decodePem(pem.replace("END PUBLIC DATA", "END CERTIFICATE")));
  assert.throws(() => decodePem(pem.replace("MAMCAQE=", "MAMCAQ=")));
  assert.throws(() => decodePem(`${pem}\n${pem}`));
});

test("decodePem: enforces decoded byte bound including exact boundary", () => {
  assert.deepEqual(decodePem(pem, { maxBytes: der.length }).der, der);
  assert.throws(() => decodePem(pem, { maxBytes: der.length - 1 }), RangeError);
});

test("validateDer: requires one canonical complete value and returns a copy", () => {
  assert.deepEqual(validateDer(der), der);
  for (const invalid of [
    Uint8Array.from([...der, 0]),
    Uint8Array.from([0x30, 0x81, 0x03, 0x02, 0x01, 0x01]),
    Uint8Array.from([0x02, 0x02, 0x00, 0x01]),
    Uint8Array.from([0x30, 0x03, 0x02, 0x02, 0x01]),
  ]) assert.throws(() => validateDer(invalid));
  assert.notEqual(validateDer(der), der);
});

test("oids: exposes stable named public-data identifiers", () => {
  assert.equal(OIDS.ed25519, "1.3.101.112");
  assert.equal(OIDS.subjectAlternativeName, "2.5.29.17");
});
