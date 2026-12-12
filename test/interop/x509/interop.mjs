import { execFileSync, spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import "reflect-metadata";
import { X509Certificate as PeculiarX509Certificate } from "@peculiar/x509";
import {
  issueCertificateFromRequest,
  createCertificateAuthority,
  createCertificateRequest,
  inspectCertificateExtensions,
  issueCertificate,
  parseCertificate,
  verifyCertificateRequest,
  verifyCertificateSignature,
} from "../../../npm/x509/mod.js";
import { Pkcs10CertificateRequest } from "@peculiar/x509";

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function der(certificate) {
  return new Uint8Array(certificate.rawData);
}

function flipLastByte(value) {
  const altered = Uint8Array.from(value);
  assert(altered.length > 0, "Cannot mutate an empty DER object");
  altered[altered.length - 1] ^= 1;
  return altered;
}

function b64(value) {
  return Buffer.from(value).toString("base64");
}

function fromHex(value) {
  assert(value.length % 2 === 0, "Rust output hex length must be even");
  return Uint8Array.from(value.match(/.{2}/gu) ?? [], (pair) => Number.parseInt(pair, 16));
}

function parseKeyValueOutput(value) {
  const result = {};
  for (const line of value.trim().split(/\r?\n/u)) {
    const splitAt = line.indexOf("=");
    assert(splitAt > 0, "Invalid interop producer output record");
    const key = line.slice(0, splitAt);
    assert(!Object.hasOwn(result, key), `Duplicate producer record: ${key}`);
    result[key] = fromHex(line.slice(splitAt + 1));
  }
  for (const key of [
    "RUST_ROOT", "RUST_INTERMEDIATE", "RUST_LEAF", "RUST_CSR",
    "COMMON_ROOT", "COMMON_INTERMEDIATE", "COMMON_LEAF",
  ]) {
    assert(Object.hasOwn(result, key), `Missing required producer record: ${key}`);
  }
  return result;
}

function asPem(label, bytes) {
  const base64 = Buffer.from(bytes).toString("base64");
  const lines = base64.match(/.{1,64}/gu) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function verifyCsrWithOpenSsl(pem, expectedSuccess) {
  const result = spawnSync("openssl", ["req", "-in", "-", "-verify", "-noout"], {
    input: pem,
    encoding: "utf8",
  });
  assert(!result.error, `OpenSSL CSR verification could not run: ${result.error?.message}`);
  assert(result.status !== null, "OpenSSL CSR verification was terminated without an exit status");
  const output = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
  if (expectedSuccess) {
    assert(result.status === 0, `OpenSSL rejected a valid CSR: ${output}`);
    assert(/(?:Certificate request self-signature )?verify OK(?:\r?\n|$)/iu.test(output),
      `OpenSSL did not report successful CSR signature verification: ${output}`);
  } else {
    assert(result.status !== 0, "OpenSSL accepted a CSR with a modified signature");
  }
}

const interopExtensionOptions = {
  ocspUrls: ["https://ocsp.synthetic.test/status"],
  caIssuerUrls: ["https://issuer.synthetic.test/ca.der"],
  certificatePolicies: ["1.3.6.1.4.1.55555.1"],
  extraExtensions: [{
    oid: "1.3.6.1.4.1.55555.42",
    critical: false,
    value: Uint8Array.of(
      0x0c, 0x11,
      ...new TextEncoder().encode("interop-synthetic"),
    ),
  }],
};

const working = await mkdtemp(join(tmpdir(), "neotales-x509-interop-"));
try {
  const rustProject = join(fileURLToPath(new URL(".", import.meta.url)), "rust", "Cargo.toml");
  const rustDirectory = fileURLToPath(new URL("./rust/", import.meta.url));
  const rustupBinary = join(homedir(), ".cargo", "bin", process.platform === "win32" ? "rustup.exe" : "rustup");
  const rustEnv = {
    ...process.env,
    CARGO_HOME: join(working, "cargo-home"),
    CARGO_TARGET_DIR: join(working, "cargo-target"),
  };
  const runRust = (mode, input) => execFileSync(rustupBinary, [
    "run", "1.100.0", "cargo", "run", "--locked",
    "--manifest-path", rustProject, "--", mode,
  ], { cwd: rustDirectory, encoding: "utf8", env: rustEnv, input, timeout: 600_000 });
  const rustOutput = runRust("produce");
  const rust = parseKeyValueOutput(rustOutput);
  const rustCert = (name) => new PeculiarX509Certificate(rust[name].slice().buffer);
  const rustRoot = rustCert("RUST_ROOT");
  const rustIntermediate = rustCert("RUST_INTERMEDIATE");
  const rustLeaf = rustCert("RUST_LEAF");
  assert(await verifyCertificateSignature(rustRoot, rustRoot), "JS failed to verify Rust root signature");
  assert(await verifyCertificateSignature(rustIntermediate, rustRoot), "JS failed to verify Rust intermediate signature");
  assert(await verifyCertificateSignature(rustLeaf, rustIntermediate), "JS failed to verify Rust leaf signature");
  assert(parseCertificate(rust.RUST_LEAF).subject
    .includes("rust-service.synthetic.test"), "JS did not parse the Rust-generated leaf subject");
  const rustDetails = inspectCertificateExtensions(rustLeaf);
  assert(rustDetails.some((extension) => extension.subjectAlternativeNames?.some((name) =>
    name.value === "rust-service.synthetic.test")), "JS missed the Rust leaf DNS SAN");
  assert(rustDetails.some((extension) => extension.extendedKeyUsages?.includes("1.3.6.1.5.5.7.3.1")),
    "JS missed the Rust leaf serverAuth EKU");
  const rustCsr = new Pkcs10CertificateRequest(rust.RUST_CSR.buffer);
  assert(await verifyCertificateRequest(rustCsr), "JS failed to verify the Rust-produced CSR");

  const root = await createCertificateAuthority({
    subject: "CN=Interop Synthetic Root",
    pathLength: 1,
    validityMs: 5 * 24 * 60 * 60 * 1000,
  });
  const intermediateResult = await issueCertificate(root.certificate, root.keys.privateKey, {
    subject: "CN=Interop Synthetic Intermediate",
    isCertificateAuthority: true,
    pathLength: 0,
    dnsNames: ["js-ca.synthetic.test"],
    extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
    validityMs: 3 * 24 * 60 * 60 * 1000,
  });
  const leafResult = await issueCertificate(intermediateResult.certificate, intermediateResult.keys.privateKey, {
    subject: "CN=service.synthetic.test",
    dnsNames: ["service.synthetic.test"],
    ipAddresses: ["127.0.0.1"],
    keyUsages: 1,
    extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
    validityMs: 12 * 60 * 60 * 1000,
    ...interopExtensionOptions,
  });
  const csrResult = await createCertificateRequest({
    subject: "CN=request.synthetic.test",
    dnsNames: ["request.synthetic.test"],
    ...interopExtensionOptions,
  });
  const authorizedRustCsr = await issueCertificateFromRequest(
    intermediateResult.certificate,
    intermediateResult.keys.privateKey,
    rustCsr,
    {
      subject: "CN=authorized.synthetic.test",
      dnsNames: ["authorized.synthetic.test"],
      ipAddresses: ["127.0.0.1"],
      extendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
      validityMs: 6 * 60 * 60 * 1000,
    },
  );

  assert(await verifyCertificateRequest(csrResult.request), "Builder CSR proof-of-possession verification failed");
  assert(await verifyCertificateSignature(intermediateResult.certificate, root.certificate), "Builder intermediate signature check failed");
  assert(await verifyCertificateSignature(leafResult.certificate, intermediateResult.certificate), "Builder leaf signature check failed");
  assert(root.keys.privateKey.extractable === false, "Root private key is extractable");
  assert(intermediateResult.keys.privateKey.extractable === false, "Intermediate private key is extractable");
  assert(leafResult.keys.privateKey.extractable === false, "Leaf private key is extractable");
  assert(await verifyCertificateSignature(authorizedRustCsr.certificate, intermediateResult.certificate),
    "JS failed to verify its Rust-CSR-issued certificate");

  const rootPem = root.certificate.toString("pem");
  const intermediatePem = intermediateResult.certificate.toString("pem");
  const leafPem = leafResult.certificate.toString("pem");
  const csrPem = csrResult.request.toString("pem");
  const csrDer = Buffer.from(csrPem.replace(/-----[^-]+-----/gu, "").replace(/\s/gu, ""), "base64");
  assert(csrDer.length > 0, "Builder CSR PEM decoded to empty DER");
  const rootPath = join(working, "root.pem");
  const intermediatePath = join(working, "intermediate.pem");
  const leafPath = join(working, "leaf.pem");
  const rustRootPath = join(working, "rust-root.pem");
  const rustIntermediatePath = join(working, "rust-intermediate.pem");
  const rustLeafPath = join(working, "rust-leaf.pem");
  await Promise.all([
    writeFile(rootPath, rootPem),
    writeFile(intermediatePath, intermediatePem),
    writeFile(leafPath, leafPem),
    writeFile(rustRootPath, rustRoot.toString("pem")),
    writeFile(rustIntermediatePath, rustIntermediate.toString("pem")),
    writeFile(rustLeafPath, rustLeaf.toString("pem")),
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
  verifyCsrWithOpenSsl(csrPem, true);
  const rustChainOutput = execFileSync("openssl", [
    "verify", "-purpose", "sslserver", "-CAfile", rustRootPath,
    "-untrusted", rustIntermediatePath, rustLeafPath,
  ], { encoding: "utf8" });
  assert(rustChainOutput.includes("OK"), "OpenSSL did not verify the Rust-produced chain");
  verifyCsrWithOpenSsl(rustCsr.toString("pem"), true);
  const corruptedCsr = Uint8Array.from(csrDer);
  corruptedCsr[corruptedCsr.length - 1] ^= 1;
  const parsedCorruptedCsr = new Pkcs10CertificateRequest(corruptedCsr.slice().buffer);
  assert(!await verifyCertificateRequest(parsedCorruptedCsr),
    "JS accepted a CSR with only its signature bytes altered");
  verifyCsrWithOpenSsl(asPem("CERTIFICATE REQUEST", corruptedCsr), false);

  const dotnetPayload = JSON.stringify({
    root: b64(der(root.certificate)),
    intermediate: b64(der(intermediateResult.certificate)),
    leaf: b64(der(leafResult.certificate)),
    csr: b64(csrDer),
    rustCsr: b64(rust.RUST_CSR),
    commonRoot: b64(rust.COMMON_ROOT),
    commonIntermediate: b64(rust.COMMON_INTERMEDIATE),
    commonLeaf: b64(rust.COMMON_LEAF),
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

  const rustInput = [
    ["JS_ROOT", der(root.certificate)],
    ["JS_INTERMEDIATE", der(intermediateResult.certificate)],
    ["JS_LEAF", der(leafResult.certificate)],
    ["JS_CSR_ISSUED", der(authorizedRustCsr.certificate)],
    ["JS_CSR", csrDer],
    ["JS_TAMPERED_CSR", corruptedCsr],
    ["RUST_CSR", rust.RUST_CSR],
    ["COMMON_ROOT", rust.COMMON_ROOT],
    ["COMMON_INTERMEDIATE", rust.COMMON_INTERMEDIATE],
    ["COMMON_LEAF", rust.COMMON_LEAF],
    ["DOTNET_CERT", Buffer.from(dotnetResult.dotnetCertificate, "base64")],
    ["JS_TAMPERED_LEAF", flipLastByte(der(leafResult.certificate))],
    ["DOTNET_TAMPERED_CERT", flipLastByte(Buffer.from(dotnetResult.dotnetCertificate, "base64"))],
  ].map(([key, value]) => `${key}=${Buffer.from(value).toString("hex")}`).join("\n") + "\n";
  const rustResult = runRust("consume", rustInput);
  assert(rustResult.includes("Rust x509-parser accepted"), "Rust independent parser did not report successful semantic checks");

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
