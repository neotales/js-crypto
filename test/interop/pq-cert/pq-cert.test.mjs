import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  issuePqCertificate,
  issuePqCertificateFromIssuer,
  parsePqCertificate,
  PQ_OIDS,
} from "../../../npm/x509/mod.js";

const VERSION = spawnSync("openssl", ["version"], { encoding: "utf8" });
assert.equal(VERSION.status, 0, "OpenSSL must be available");
assert.match(VERSION.stdout, /^OpenSSL 4\.1\.1(?:\s|$)/u, "this opt-in peer is pinned to OpenSSL 4.1.1");

function run(args, input) {
  const result = spawnSync("openssl", args, { input, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  assert.ifError(result.error);
  assert.equal(result.signal, null, `OpenSSL ${args[0]} did not exit normally`);
  return result;
}

function pem(der, label) {
  const encoded = Buffer.from(der).toString("base64").match(/.{1,64}/gu).join("\n");
  return `-----BEGIN ${label}-----\n${encoded}\n-----END ${label}-----\n`;
}

function name(commonName) {
  // Build canonical X.500 Name DER without serializing any private key material.
  const oid = Buffer.from("550403", "hex");
  const text = Buffer.from(commonName, "utf8");
  const atv = Buffer.concat([Buffer.from([0x30, oid.length + text.length + 4, 0x06, oid.length]), oid,
    Buffer.from([0x0c, text.length]), text]);
  return Buffer.concat([Buffer.from([0x30, atv.length + 2, 0x31, atv.length]), atv]);
}

function der(tag, content) {
  if (content.length < 128) return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const bytes = [];
  for (let length = content.length; length > 0; length >>>= 8) bytes.unshift(length & 0xff);
  return Buffer.concat([Buffer.from([tag, 0x80 | bytes.length, ...bytes]), content]);
}

function algorithmOid(algorithm) {
  return algorithm === "mldsa44" ? "2.16.840.1.101.3.4.3.17"
    : algorithm === "mldsa65" ? "2.16.840.1.101.3.4.3.18"
    : "2.16.840.1.101.3.4.3.19";
}

function rawSpki(oidText, rawKey) {
  const arcs = oidText.split(".").map(Number);
  const values = [arcs[0] * 40 + arcs[1], ...arcs.slice(2)];
  const body = [];
  for (const value of values) {
    let current = value;
    const bytes = [current & 0x7f];
    while ((current = Math.floor(current / 128)) > 0) bytes.unshift((current & 0x7f) | 0x80);
    body.push(...bytes);
  }
  const oid = der(0x06, Buffer.from(body));
  const bitString = der(0x03, Buffer.concat([Buffer.from([0]), rawKey]));
  const algorithm = der(0x30, oid);
  return der(0x30, Buffer.concat([algorithm, bitString]));
}

function opensslInputCertificate(der) {
  return run(["x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-text"], der);
}

async function certificatePair(algorithm, implementation) {
  const keys = implementation.keygen();
  const subjectSpki = rawSpki(algorithmOid(algorithm), keys.publicKey);
  const signer = {
    algorithm,
    publicKeyInfo: subjectSpki,
    sign: (message) => implementation.sign(message, keys.secretKey),
  };
  const common = {
    issuerName: new Uint8Array(name(`Synthetic ${algorithm} root`)),
    notBefore: new Date("2020-01-01T00:00:00Z"),
    notAfter: new Date("2040-01-01T00:00:00Z"),
    signer,
  };
  const root = await issuePqCertificate({
    ...common,
    subjectName: common.issuerName,
    serialNumber: 1n,
    subjectKeyAlgorithm: algorithm,
    subjectPublicKeyInfo: new Uint8Array(subjectSpki),
    isCertificateAuthority: true,
  });
  const leaf = await issuePqCertificateFromIssuer({
    issuerCertificate: root,
    now: new Date("2026-06-01T00:00:00Z"),
    subjectName: new Uint8Array(name(`Synthetic ${algorithm} leaf`)),
    serialNumber: 2n,
    notBefore: new Date("2026-03-01T00:00:00Z"),
    notAfter: new Date("2030-11-01T00:00:00Z"),
    subjectKeyAlgorithm: "mlkem768",
    subjectPublicKeyInfo: new Uint8Array(rawSpki(PQ_OIDS.mlkem768, new Uint8Array(1184))),
    signer,
  });
  return { root, leaf };
}

test("OpenSSL 4.1.1 parses and verifies JS ML-DSA 44/65/87 certificates", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "pq-cert-"));
  try {
    for (const [algorithm, implementation] of [
      ["mldsa44", ml_dsa44],
      ["mldsa65", ml_dsa65],
      ["mldsa87", ml_dsa87],
    ]) {
      const { root, leaf } = await certificatePair(algorithm, implementation);
      const parsed = parsePqCertificate(leaf);
      assert.equal(parsed.subjectPublicKeyAlgorithm, "mlkem768");
      assert.notEqual(parsed.subjectPublicKeyAlgorithm, parsed.signatureAlgorithm);
      assert.equal(parsed.signatureAlgorithm, algorithm, "issuer signature algorithm");
      const inspection = opensslInputCertificate(leaf);
      assert.equal(inspection.status, 0, inspection.stderr);
      assert.match(inspection.stdout, /Synthetic .* leaf/u);
      assert.match(inspection.stdout, /Signature Algorithm: ML-DSA/u);
      assert.match(inspection.stdout, /Public Key Algorithm: ML-KEM-768/u);

      const rootPath = join(directory, `${algorithm}-root.pem`);
      const leafPath = join(directory, `${algorithm}-leaf.pem`);
      writeFileSync(rootPath, pem(root, "CERTIFICATE"));
      writeFileSync(leafPath, pem(leaf, "CERTIFICATE"));
      const verified = run(["verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", rootPath, leafPath]);
      assert.equal(verified.status, 0, verified.stderr);
      assert.match(`${verified.stdout}\n${verified.stderr}`, /: OK\s*$/u);

      const altered = Buffer.from(leaf);
      altered[altered.length - 1] ^= 1;
      const alteredPath = join(directory, `${algorithm}-altered.pem`);
      writeFileSync(alteredPath, pem(altered, "CERTIFICATE"));
      const rejected = run(["verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", rootPath, alteredPath]);
      assert.ok(Number.isInteger(rejected.status), "tamper verification did not return a process status");
      assert.notEqual(rejected.status, 0);
      assert.match(`${rejected.stdout}\n${rejected.stderr}`, /^\s*error \d+ at \d+ depth lookup: certificate signature failure\s*$/imu);
      t.diagnostic(`${algorithm}: explicitly rooted signature accepted; altered signature rejected`);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
