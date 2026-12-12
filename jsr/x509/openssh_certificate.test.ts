import {
  OpenSshCertificateError,
  parseOpenSshCertificate,
  verifyOpenSshCertificate,
} from "./openssh_certificate.ts";

function string(value: Uint8Array | string): Uint8Array {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  const output = new Uint8Array(4 + bytes.length);
  new DataView(output.buffer).setUint32(0, bytes.length, false);
  output.set(bytes, 4);
  return output;
}

function join(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function u32(value: number): Uint8Array {
  const output = new Uint8Array(4);
  new DataView(output.buffer).setUint32(0, value, false);
  return output;
}

function u64(value: bigint): Uint8Array {
  const output = new Uint8Array(8);
  new DataView(output.buffer).setBigUint64(0, value, false);
  return output;
}

const ca = join(string("ssh-ed25519"), string(new Uint8Array(32).fill(7)));
const signature = join(string("ssh-ed25519"), string(new Uint8Array(64)));

function syntheticCertificate(options: Uint8Array<ArrayBufferLike> = new Uint8Array()): Uint8Array {
  const principals = string("host.example");
  const signedPrefix = join(
    string("ssh-ed25519-cert-v01@openssh.com"),
    string(new Uint8Array([1])),
    string(new Uint8Array(32).fill(9)),
    u64(12n),
    u32(2),
    string("test"),
    string(principals),
    u64(100n),
    u64(200n),
    string(options),
    string(new Uint8Array()),
    string(new Uint8Array()),
    string(ca),
  );
  return join(signedPrefix, string(signature));
}

function signedPrefix(caKey: Uint8Array): Uint8Array {
  return join(
    string("ssh-ed25519-cert-v01@openssh.com"),
    string(new Uint8Array([1])),
    string(new Uint8Array(32).fill(9)),
    u64(12n),
    u32(2),
    string("test"),
    string(string("host.example")),
    u64(100n),
    u64(200n),
    string(new Uint8Array()),
    string(new Uint8Array()),
    string(new Uint8Array()),
    string(caKey),
  );
}

Deno.test("parses bounded public OpenSSH certificate fields without claiming trust", () => {
  const certificate = parseOpenSshCertificate(syntheticCertificate());
  if (
    certificate.type !== "host" || certificate.serial !== 12n ||
    certificate.principals[0] !== "host.example" || certificate.validBefore !== 200n
  ) throw new Error("Synthetic certificate fields were not parsed");
  if (certificate.subjectPublicKey.length !== 51) throw new Error("Subject key blob was not preserved");
});

Deno.test("verifier denies unknown critical options before considering signature", async () => {
  const option = join(string("unknown"), string("opaque"));
  const certificate = parseOpenSshCertificate(syntheticCertificate(option));
  try {
    await verifyOpenSshCertificate(certificate, ca, {
      type: "host",
      principal: "host.example",
      now: 150n,
    });
  } catch (error) {
    if (error instanceof OpenSshCertificateError && error.code === "POLICY_REJECTED") return;
    throw error;
  }
  throw new Error("Unknown critical option passed policy");
});

Deno.test("rejects wrong principal and truncation", async () => {
  const certificate = parseOpenSshCertificate(syntheticCertificate());
  let denied = false;
  try {
    await verifyOpenSshCertificate(certificate, ca, {
      type: "host",
      principal: "other.example",
      now: 150n,
    });
  } catch (error) {
    denied = error instanceof OpenSshCertificateError && error.code === "POLICY_REJECTED";
  }
  if (!denied) throw new Error("Wrong principal passed policy");
  try {
    parseOpenSshCertificate(syntheticCertificate().subarray(0, 20));
  } catch (error) {
    if (error instanceof OpenSshCertificateError && error.code === "INVALID_FORMAT") return;
    throw error;
  }
  throw new Error("Truncated certificate was accepted");
});

Deno.test("distinguishes unsupported certificate algorithms", () => {
  try {
    parseOpenSshCertificate(string("ssh-dss-cert-v01@openssh.com"));
  } catch (error) {
    if (error instanceof OpenSshCertificateError && error.code === "UNSUPPORTED_ALGORITHM") return;
    throw error;
  }
  throw new Error("Unsupported algorithm was accepted");
});

Deno.test("verifies a synthetic Ed25519 certificate against the explicit CA blob", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const caKey = join(string("ssh-ed25519"), string(publicKey));
  const signed = signedPrefix(caKey);
  const signatureBytes = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, new Uint8Array(signed).buffer),
  );
  const cert = join(signed, string(join(string("ssh-ed25519"), string(signatureBytes))));
  const parsed = parseOpenSshCertificate(cert);
  await verifyOpenSshCertificate(parsed, caKey, {
    type: "host",
    principal: "host.example",
    now: 150n,
  });
});
