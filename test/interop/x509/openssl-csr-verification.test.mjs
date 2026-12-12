import assert from "node:assert/strict";
import test from "node:test";
import { assertOpenSslCsrVerification } from "./openssl-csr-verification.mjs";

const legacyOpenSsl3Failure = {
  status: 0,
  signal: null,
  stdout: "",
  stderr: "Certificate request self-signature verify failure\n",
};

const openSsl4Failure = {
  status: 1,
  signal: null,
  stdout: "Certificate request self-signature verify failure\n",
  stderr: "",
};

test("OpenSSL 3.0.13 legacy zero status requires the explicit failure diagnostic", () => {
  assert.doesNotThrow(() => assertOpenSslCsrVerification(
    legacyOpenSsl3Failure, false, "OpenSSL 3.0.13",
  ));
});

test("OpenSSL 4.0 failure status requires the explicit failure diagnostic", () => {
  assert.doesNotThrow(() => assertOpenSslCsrVerification(
    openSsl4Failure, false, "OpenSSL 4.0.0",
  ));
});

test("successful verification requires the success diagnostic in either output channel", () => {
  assert.doesNotThrow(() => assertOpenSslCsrVerification({
    status: 0,
    signal: null,
    stdout: "",
    stderr: "Certificate request self-signature verify OK\n",
  }, true, "OpenSSL 4.0.0"));
});

test("unrelated nonzero exit cannot classify a modified signature as rejected", () => {
  assert.throws(() => assertOpenSslCsrVerification({
    status: 1,
    signal: null,
    stdout: "",
    stderr: "Error loading configuration\n",
  }, false, "OpenSSL 4.0.0"), /expected CSR signature failure/u);
});

test("zero status without an explicit failure diagnostic is rejected", () => {
  assert.throws(() => assertOpenSslCsrVerification({
    status: 0,
    signal: null,
    stdout: "",
    stderr: "",
  }, false, "OpenSSL 3.0.13"), /expected CSR signature failure/u);
});

test("spawn errors, crashes, and contradictory diagnostics are rejected", () => {
  assert.throws(() => assertOpenSslCsrVerification({
    error: new Error("spawn failed"),
    status: null,
    signal: null,
  }, false, "OpenSSL 3.0.13"), /could not complete normally/u);
  assert.throws(() => assertOpenSslCsrVerification({
    status: null,
    signal: "SIGSEGV",
    stdout: "Certificate request self-signature verify failure\n",
    stderr: "",
  }, false, "OpenSSL 4.0.0"), /could not complete normally/u);
  assert.throws(() => assertOpenSslCsrVerification({
    status: 1,
    signal: null,
    stdout: "Certificate request self-signature verify failure\nCertificate request self-signature verify OK\n",
    stderr: "",
  }, false, "OpenSSL 4.0.0"), /expected CSR signature failure/u);
});

test("zero status with the failure text is allowed only for verified OpenSSL 3.0.13", () => {
  assert.throws(() => assertOpenSslCsrVerification(
    legacyOpenSsl3Failure, false, "OpenSSL 3.0.14",
  ), /outside the verified legacy behavior/u);
  assert.throws(() => assertOpenSslCsrVerification(
    legacyOpenSsl3Failure, false, "OpenSSL 4.0.0",
  ), /outside the verified legacy behavior/u);
});
