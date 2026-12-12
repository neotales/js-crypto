import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { test } from 'node:test';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { AsnConvert } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier, AttributeTypeAndValue, AttributeValue, Name, RelativeDistinguishedName, SubjectPublicKeyInfo } from '@peculiar/asn1-x509';
import { issuePqCertificate, parsePqCertificate, PQ_OIDS, verifyPqCertificateSignature } from '../../../npm/x509/mod.js';

const repo = resolve(import.meta.dirname, '../../..');

function runRust(args, env) {
  const result = spawnSync('cargo', ['run', '--locked', '--quiet', '--manifest-path', 'test/interop/pq/rust/Cargo.toml', '--', ...args], {
    cwd: repo, env, encoding: 'utf8',
  });
  assert.equal(result.status, 0, `Rust interop helper failed: ${result.stderr}`);
}

function name(label) {
  const attribute = new AttributeTypeAndValue({ type: '2.5.4.3', value: new AttributeValue({ utf8String: label }) });
  return new Uint8Array(AsnConvert.serialize(new Name([new RelativeDistinguishedName([attribute])])));
}

function spki(oid, raw) {
  return new Uint8Array(AsnConvert.serialize(new SubjectPublicKeyInfo({
    algorithm: new AlgorithmIdentifier({ algorithm: oid }), subjectPublicKey: Uint8Array.from(raw).buffer,
  })));
}

test('RustCrypto ML-DSA-44 certificates interoperate with JS and ML-KEM subject OIDs remain distinct', async (t) => {
  const temporary = mkdtempSync(join(tmpdir(), 'pq-x509-interop-'));
  if (process.platform !== 'win32') chmodSync(temporary, 0o700);
  t.after(() => rmSync(temporary, { recursive: true, force: true }));
  const cargoCache = join(temporary, 'cargo-home');
  const rustupHome = process.env.RUSTUP_HOME ?? join(process.env.HOME, '.rustup');
  const rustupBin = join(process.env.CARGO_HOME ?? join(process.env.HOME, '.cargo'), 'bin');
  const env = {
    PATH: [rustupBin, process.env.PATH].filter(Boolean).join(delimiter),
    HOME: temporary,
    RUSTUP_HOME: rustupHome,
    RUSTUP_TOOLCHAIN: process.env.RUSTUP_TOOLCHAIN ?? '1.100.0',
    CARGO_HOME: cargoCache,
    CARGO_TARGET_DIR: join(temporary, 'cargo-target'),
  };
  const rustCertificate = join(temporary, 'rust-issued.der');
  const rustSpki = join(temporary, 'rust-issuer.spki.der');
  runRust(['issue', rustCertificate, rustSpki], env);
  const rustCert = new Uint8Array(readFileSync(rustCertificate));
  const rustIssuerSpki = new Uint8Array(readFileSync(rustSpki));
  const parsedRust = parsePqCertificate(rustCert);
  assert.equal(parsedRust.signatureAlgorithm, 'mldsa44');
  assert.equal(parsedRust.subjectPublicKeyAlgorithm, 'mldsa44');
  const parsedRustSpki = spki(PQ_OIDS.mldsa44, parsedRust.subjectPublicKey);
  assert.deepEqual(rustIssuerSpki, parsedRustSpki, 'Rust issuer SPKI differs from the certificate subject key');
  const rustIssuer = AsnConvert.parse(rustIssuerSpki.buffer, SubjectPublicKeyInfo);
  const rustIssuerKey = new Uint8Array(rustIssuer.subjectPublicKey);
  assert.equal(await verifyPqCertificateSignature(parsedRust, 'mldsa44', rustIssuerKey), true);
  assert.equal(await verifyPqCertificateSignature({ ...parsedRust, tbsCertificate: parsedRust.tbsCertificate.map((b, i) => i === 5 ? b ^ 1 : b) }, 'mldsa44', rustIssuerKey), false);

  const jsSignerKeys = ml_dsa44.keygen();
  const issuerSpki = spki(PQ_OIDS.mldsa44, jsSignerKeys.publicKey);
  const kemKeys = ml_kem768.keygen();
  const kemSpki = spki(PQ_OIDS.mlkem768, kemKeys.publicKey);
  const jsCertificate = await issuePqCertificate({
    issuerName: name('Interop JS ML-DSA issuer'), subjectName: name('Interop ML-KEM leaf'),
    serialNumber: 71n, notBefore: new Date('2026-01-01T00:00:00Z'), notAfter: new Date('2027-01-01T00:00:00Z'),
    subjectKeyAlgorithm: 'mlkem768', subjectPublicKeyInfo: kemSpki,
    signer: { algorithm: 'mldsa44', publicKeyInfo: issuerSpki, sign: (message) => ml_dsa44.sign(message, jsSignerKeys.secretKey) },
  });
  const parsedJs = parsePqCertificate(jsCertificate);
  assert.equal(parsedJs.signatureAlgorithm, 'mldsa44');
  assert.equal(parsedJs.subjectPublicKeyAlgorithm, 'mlkem768');
  assert.equal(await verifyPqCertificateSignature(parsedJs, 'mldsa44', jsSignerKeys.publicKey), true);
  assert.equal(await verifyPqCertificateSignature({ ...parsedJs, tbsCertificate: parsedJs.tbsCertificate.map((b, i) => i === 5 ? b ^ 1 : b) }, 'mldsa44', jsSignerKeys.publicKey), false);

  const jsCertificatePath = join(temporary, 'js-issued-kem-leaf.der');
  const issuerSpkiPath = join(temporary, 'js-issuer.spki.der');
  writeFileSync(jsCertificatePath, jsCertificate);
  writeFileSync(issuerSpkiPath, issuerSpki);
  runRust(['verify', jsCertificatePath, issuerSpkiPath], env);
});
