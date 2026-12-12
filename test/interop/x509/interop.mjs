import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import "reflect-metadata";
import { X509Certificate as PeculiarX509Certificate } from "@peculiar/x509";
import {
  createCertificateAuthority,
  createCertificateRequest,
  inspectCertificateExtensions,
  issueCertificate,
  parseCertificate,
  verifyCertificateRequest,
  verifyCertificateSignature,
} from "../../../npm/x509/mod.js";

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function der(certificate) {
  return new Uint8Array(certificate.rawData);
}

function b64(value) {
  return Buffer.from(value).toString("base64");
}

const working = await mkdtemp(join(tmpdir(), "neotales-x509-interop-"));
try {
  const root = await createCertificateAuthority({
    subject: "CN=Interop Synthetic Root",
    pathLength: 1,
    validityMs: 5 * 24 * 60 * 60 * 1000,
  });
  const intermediateResult = await issueCertificate(root.certificate, root.keys.privateKey, {
    subject: "CN=Interop Synthetic Intermediate",
    isCertificateAuthority: true,
    pathLength: 0,
    validityMs: 3 * 24 * 60 * 60 * 1000,
  });
  const leafResult = await issueCertificate(intermediateResult.certificate, intermediateResult.keys.privateKey, {
    subject: "CN=service.synthetic.test",
    dnsNames: ["service.synthetic.test"],
    ipAddresses: ["127.0.0.1"],
    keyUsages: 1,
    extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
    validityMs: 12 * 60 * 60 * 1000,
  });
  const csrResult = await createCertificateRequest({
    subject: "CN=request.synthetic.test",
    dnsNames: ["request.synthetic.test"],
  });

  assert(await verifyCertificateRequest(csrResult.request), "Builder CSR proof-of-possession verification failed");
  assert(await verifyCertificateSignature(intermediateResult.certificate, root.certificate), "Builder intermediate signature check failed");
  assert(await verifyCertificateSignature(leafResult.certificate, intermediateResult.certificate), "Builder leaf signature check failed");
  assert(root.keys.privateKey.extractable === false, "Root private key is extractable");
  assert(intermediateResult.keys.privateKey.extractable === false, "Intermediate private key is extractable");
  assert(leafResult.keys.privateKey.extractable === false, "Leaf private key is extractable");

  const rootPem = root.certificate.toString("pem");
  const intermediatePem = intermediateResult.certificate.toString("pem");
  const leafPem = leafResult.certificate.toString("pem");
  const csrPem = csrResult.request.toString("pem");
  const rootPath = join(working, "root.pem");
  const intermediatePath = join(working, "intermediate.pem");
  const leafPath = join(working, "leaf.pem");
  await Promise.all([
    writeFile(rootPath, rootPem),
    writeFile(intermediatePath, intermediatePem),
    writeFile(leafPath, leafPem),
  ]);

  const certOutput = execFileSync("openssl", [
    "x509", "-inform", "PEM", "-noout", "-checkend", "0",
    "-subject", "-issuer", "-dates", "-ext", "subjectAltName,extendedKeyUsage,keyUsage",
  ], { input: leafPem, encoding: "utf8" });
  for (const expected of [
    "service.synthetic.test",
    "IP Address:127.0.0.1",
    "TLS Web Server Authentication",
    "Digital Signature",
    "notBefore=",
    "notAfter=",
  ]) {
    assert(certOutput.includes(expected), `OpenSSL certificate inspection omitted ${expected}`);
  }
  const chainOutput = execFileSync("openssl", [
    "verify", "-purpose", "sslserver", "-CAfile", rootPath,
    "-untrusted", intermediatePath, leafPath,
  ], { encoding: "utf8" });
  assert(chainOutput.includes("OK"), "OpenSSL did not verify the chain");
  const csrOutput = execFileSync("openssl", ["req", "-in", "-", "-verify", "-noout"], {
    input: csrPem,
    encoding: "utf8",
  });
  assert(csrOutput.includes("verify OK"), "OpenSSL did not verify the CSR signature");

  const dotnetPayload = JSON.stringify({
    root: b64(der(root.certificate)),
    intermediate: b64(der(intermediateResult.certificate)),
    leaf: b64(der(leafResult.certificate)),
    csr: b64(new Uint8Array(csrResult.request.rawData)),
  });
  const dotnetProject = join(fileURLToPath(new URL(".", import.meta.url)), "Interop.csproj");
  const dotnetOutput = execFileSync("dotnet", [
    "run", "--project", dotnetProject, "--no-launch-profile",
    "-p:BaseIntermediateOutputPath=" + join(working, "obj") + "/",
    "-p:BaseOutputPath=" + join(working, "bin") + "/",
    "--",
  ], {
    input: dotnetPayload,
    encoding: "utf8",
    env: {
      ...process.env,
      DOTNET_CLI_HOME: join(working, "dotnet-home"),
      NUGET_PACKAGES: join(working, "nuget"),
      DOTNET_CLI_TELEMETRY_OPTOUT: "1",
      DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
      DOTNET_NOLOGO: "1",
    },
  });
  const jsonLine = dotnetOutput.split(/\r?\n/u).find((line) => line.startsWith("{"));
  assert(jsonLine, "Independent .NET verifier returned no result JSON");
  const dotnetResult = JSON.parse(jsonLine);
  assert(dotnetResult.ok, ".NET did not verify the synthetic certificate chain and CSR");
  assert(dotnetResult.dotnetSignatureAlgorithm === "1.2.840.10045.4.3.2",
    ".NET-generated certificate did not use the expected ECDSA/SHA-256 signature OID");

  const independentCertificate = new PeculiarX509Certificate(
    Uint8Array.from(Buffer.from(dotnetResult.dotnetCertificate, "base64")).buffer,
  );
  const metadata = parseCertificate(new Uint8Array(independentCertificate.rawData));
  assert(metadata.subject.includes("dotnet.synthetic.test"), ".NET-produced certificate subject did not parse");
  assert(await verifyCertificateSignature(independentCertificate, independentCertificate),
    "JS did not verify the independent .NET certificate signature");

  const details = inspectCertificateExtensions(leafResult.certificate);
  assert(details.some((extension) => extension.subjectAlternativeNames?.some((name) =>
    name.value === "service.synthetic.test")), "JS SAN inspection missed the DNS name");
  assert(details.some((extension) => extension.subjectAlternativeNames?.some((name) =>
    name.value === "127.0.0.1")), "JS SAN inspection missed the IP address");
  assert(details.some((extension) => extension.extendedKeyUsages?.includes("1.3.6.1.5.5.7.3.1")),
    "JS EKU inspection missed serverAuth");
  assert(details.some((extension) => extension.keyUsages?.includes("digitalSignature")),
    "JS key usage inspection missed digitalSignature");

  console.log("X.509 interop passed: OpenSSL and .NET verified ephemeral JS certificates/CSR; JS parsed and verified .NET public certificate.");
} finally {
  await rm(working, { recursive: true, force: true });
}
