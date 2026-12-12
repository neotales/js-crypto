import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  OpenSshCertificateError,
  parseOpenSshCertificate,
  verifyOpenSshCertificate,
} from "./mod.ts";

function string(value: Uint8Array | string): Uint8Array {
  const bytes = typeof value === "string"
    ? new TextEncoder().encode(value)
    : value;
  const output = new Uint8Array(4 + bytes.length);
  new DataView(output.buffer).setUint32(0, bytes.length, false);
  output.set(bytes, 4);
  return output;
}

function join(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(
    parts.reduce((sum, part) => sum + part.length, 0),
  );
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

function syntheticCertificate(
  options: Uint8Array<ArrayBufferLike> = new Uint8Array(),
): Uint8Array {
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
  return certificatePrefix(
    "ssh-ed25519-cert-v01@openssh.com",
    string(new Uint8Array(32).fill(9)),
    caKey,
  );
}

function certificatePrefix(
  certificateAlgorithm: string,
  subjectField: Uint8Array,
  caKey: Uint8Array,
): Uint8Array {
  return join(
    string(certificateAlgorithm),
    string(new Uint8Array([1])),
    subjectField,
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

async function compositeMessage(
  label: string,
  message: Uint8Array,
): Promise<Uint8Array> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-512", new Uint8Array(message).buffer),
  );
  return join(
    new TextEncoder().encode("CompositeAlgorithmSignatures2025"),
    new TextEncoder().encode(label),
    new Uint8Array([0]),
    digest,
  );
}

function unsignedMpint(input: Uint8Array): Uint8Array {
  let start = 0;
  while (start < input.length - 1 && input[start] === 0) start++;
  const magnitude = input.subarray(start);
  if (magnitude[0] & 0x80) return join(new Uint8Array([0]), magnitude);
  return magnitude;
}

function fromBase64Url(input: string): Uint8Array {
  const base64 = input.replaceAll("-", "+").replaceAll("_", "/");
  return Uint8Array.from(
    atob(base64 + "=".repeat((4 - base64.length % 4) % 4)),
    (char) => char.charCodeAt(0),
  );
}

Deno.test("parses bounded public OpenSSH certificate fields without claiming trust", () => {
  const certificate = parseOpenSshCertificate(syntheticCertificate());
  if (
    certificate.type !== "host" || certificate.serial !== 12n ||
    certificate.principals[0] !== "host.example" ||
    certificate.validBefore !== 200n
  ) throw new Error("Synthetic certificate fields were not parsed");
  if (certificate.subjectPublicKey.length !== 51) {
    throw new Error("Subject key blob was not preserved");
  }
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
    if (
      error instanceof OpenSshCertificateError &&
      error.code === "POLICY_REJECTED"
    ) return;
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
    denied = error instanceof OpenSshCertificateError &&
      error.code === "POLICY_REJECTED";
  }
  if (!denied) throw new Error("Wrong principal passed policy");
  try {
    parseOpenSshCertificate(syntheticCertificate().subarray(0, 20));
  } catch (error) {
    if (
      error instanceof OpenSshCertificateError &&
      error.code === "INVALID_FORMAT"
    ) return;
    throw error;
  }
  throw new Error("Truncated certificate was accepted");
});

Deno.test("distinguishes unsupported certificate algorithms", () => {
  try {
    parseOpenSshCertificate(string("ssh-dss-cert-v01@openssh.com"));
  } catch (error) {
    if (
      error instanceof OpenSshCertificateError &&
      error.code === "UNSUPPORTED_ALGORITHM"
    ) return;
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
  const publicKey = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  const caKey = join(string("ssh-ed25519"), string(publicKey));
  const signed = signedPrefix(caKey);
  const signatureBytes = new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      pair.privateKey,
      new Uint8Array(signed).buffer,
    ),
  );
  const cert = join(
    signed,
    string(join(string("ssh-ed25519"), string(signatureBytes))),
  );
  const parsed = parseOpenSshCertificate(cert);
  await verifyOpenSshCertificate(parsed, caKey, {
    type: "host",
    principal: "host.example",
    now: 150n,
  });
});

Deno.test("verifies and rejects synthetic RSA certificate signatures", async () => {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  if (!jwk.n || !jwk.e) {
    throw new Error("RSA public components were not exported");
  }
  const caKey = join(
    string("ssh-rsa"),
    string(unsignedMpint(fromBase64Url(jwk.e))),
    string(unsignedMpint(fromBase64Url(jwk.n))),
  );
  const signed = signedPrefix(caKey);
  const signatureBytes = new Uint8Array(
    await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      pair.privateKey,
      new Uint8Array(signed).buffer,
    ),
  );
  const cert = join(
    signed,
    string(join(string("rsa-sha2-256"), string(signatureBytes))),
  );
  const parsed = parseOpenSshCertificate(cert);
  const policy = {
    type: "host" as const,
    principal: "host.example",
    now: 150n,
  };
  await verifyOpenSshCertificate(parsed, caKey, policy);

  signatureBytes[0] ^= 1;
  const invalidCert = parseOpenSshCertificate(
    join(signed, string(join(string("rsa-sha2-256"), string(signatureBytes)))),
  );
  try {
    await verifyOpenSshCertificate(invalidCert, caKey, policy);
  } catch (error) {
    if (
      error instanceof OpenSshCertificateError &&
      error.code === "INVALID_SIGNATURE"
    ) return;
    throw error;
  }
  throw new Error("Tampered RSA signature was accepted");
});

Deno.test("verifies and rejects synthetic P-256 SSH-encoded ECDSA signatures", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const point = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  const caKey = join(
    string("ecdsa-sha2-nistp256"),
    string("nistp256"),
    string(point),
  );
  const signed = signedPrefix(caKey);
  const raw = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      pair.privateKey,
      new Uint8Array(signed).buffer,
    ),
  );
  if (raw.length !== 64) {
    throw new Error("Web Crypto did not return raw P-256 signature");
  }
  const sshSignature = join(
    string("ecdsa-sha2-nistp256"),
    string(
      join(
        string(unsignedMpint(raw.subarray(0, 32))),
        string(unsignedMpint(raw.subarray(32))),
      ),
    ),
  );
  const cert = join(signed, string(sshSignature));
  const parsed = parseOpenSshCertificate(cert);
  const policy = {
    type: "host" as const,
    principal: "host.example",
    now: 150n,
  };
  await verifyOpenSshCertificate(parsed, caKey, policy);

  const damaged = raw.slice();
  damaged[0] ^= 1;
  const badSignature = join(
    string("ecdsa-sha2-nistp256"),
    string(
      join(
        string(unsignedMpint(damaged.subarray(0, 32))),
        string(unsignedMpint(damaged.subarray(32))),
      ),
    ),
  );
  const invalidCert = parseOpenSshCertificate(
    join(signed, string(badSignature)),
  );
  try {
    await verifyOpenSshCertificate(invalidCert, caKey, policy);
  } catch (error) {
    if (
      error instanceof OpenSshCertificateError &&
      error.code === "INVALID_SIGNATURE"
    ) return;
    throw error;
  }
  throw new Error("Tampered P-256 signature was accepted");
});

Deno.test("verifies and rejects synthetic P-384 and P-521 SSH-encoded ECDSA signatures", async () => {
  for (
    const curve of [
      {
        webName: "P-384",
        sshName: "nistp384",
        algorithm: "ecdsa-sha2-nistp384",
        hash: "SHA-384",
        size: 48,
      },
      {
        webName: "P-521",
        sshName: "nistp521",
        algorithm: "ecdsa-sha2-nistp521",
        hash: "SHA-512",
        size: 66,
      },
    ] as const
  ) {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: curve.webName },
      true,
      ["sign", "verify"],
    ) as CryptoKeyPair;
    const point = new Uint8Array(
      await crypto.subtle.exportKey("raw", pair.publicKey),
    );
    const caKey = join(
      string(curve.algorithm),
      string(curve.sshName),
      string(point),
    );
    const signed = certificatePrefix(
      `${curve.algorithm}-cert-v01@openssh.com`,
      join(string(curve.sshName), string(point)),
      caKey,
    );
    const raw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: curve.hash },
        pair.privateKey,
        new Uint8Array(signed).buffer,
      ),
    );
    const toSsh = (signature: Uint8Array) =>
      join(
        string(curve.algorithm),
        string(join(
          string(unsignedMpint(signature.subarray(0, curve.size))),
          string(unsignedMpint(signature.subarray(curve.size))),
        )),
      );
    const policy = {
      type: "host" as const,
      principal: "host.example",
      now: 150n,
    };
    await verifyOpenSshCertificate(
      parseOpenSshCertificate(join(signed, string(toSsh(raw)))),
      caKey,
      policy,
    );

    const damaged = raw.slice();
    damaged[0] ^= 1;
    try {
      await verifyOpenSshCertificate(
        parseOpenSshCertificate(join(signed, string(toSsh(damaged)))),
        caKey,
        policy,
      );
    } catch (error) {
      if (
        error instanceof OpenSshCertificateError &&
        error.code === "INVALID_SIGNATURE"
      ) continue;
      throw error;
    }
    throw new Error(`Tampered ${curve.webName} signature was accepted`);
  }
});

Deno.test("verifies and rejects synthetic pure ML-DSA-44 certificates", async () => {
  const seed = new Uint8Array(ml_dsa44.lengths.seed!).fill(0x35);
  const { secretKey, publicKey } = ml_dsa44.keygen(seed);
  const caKey = join(string("ssh-mldsa-44"), string(publicKey));
  const signed = certificatePrefix(
    "ssh-mldsa-44-cert-v01@golang.org",
    string(publicKey),
    caKey,
  );
  const signature = ml_dsa44.sign(signed, secretKey);
  const makeCert = (value: Uint8Array) =>
    join(signed, string(join(string("ssh-mldsa-44"), string(value))));
  const policy = {
    type: "host" as const,
    principal: "host.example",
    now: 150n,
  };
  await verifyOpenSshCertificate(
    parseOpenSshCertificate(makeCert(signature)),
    caKey,
    policy,
  );

  const damaged = signature.slice();
  damaged[0] ^= 1;
  try {
    await verifyOpenSshCertificate(
      parseOpenSshCertificate(makeCert(damaged)),
      caKey,
      policy,
    );
  } catch (error) {
    if (
      error instanceof OpenSshCertificateError &&
      error.code === "INVALID_SIGNATURE"
    ) return;
    throw error;
  }
  throw new Error("Tampered ML-DSA signature was accepted");
});

Deno.test("hybrid ML-DSA-44/Ed25519 requires both signatures", async () => {
  const seed = new Uint8Array(ml_dsa44.lengths.seed!).fill(0x52);
  const { secretKey, publicKey } = ml_dsa44.keygen(seed);
  const edPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ]) as CryptoKeyPair;
  const edPublic = new Uint8Array(
    await crypto.subtle.exportKey("raw", edPair.publicKey),
  );
  const caKey = join(
    string("ssh-mldsa44-ed25519"),
    string(join(publicKey, edPublic)),
  );
  const signed = certificatePrefix(
    "ssh-mldsa44-ed25519-cert",
    string(new Uint8Array(1344).fill(3)),
    caKey,
  );
  const label = "COMPSIG-MLDSA44-Ed25519-SHA512";
  const representative = await compositeMessage(label, signed);
  const mlSignature = ml_dsa44.sign(representative, secretKey, {
    context: new TextEncoder().encode(label),
  });
  const edSignature = new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      edPair.privateKey,
      new Uint8Array(representative).buffer,
    ),
  );
  const makeCert = (composite: Uint8Array) =>
    join(
      signed,
      string(join(string("ssh-mldsa44-ed25519"), string(composite))),
    );
  const policy = {
    type: "host" as const,
    principal: "host.example",
    now: 150n,
  };
  await verifyOpenSshCertificate(
    parseOpenSshCertificate(makeCert(join(mlSignature, edSignature))),
    caKey,
    policy,
  );

  for (const damagedPart of ["mldsa", "ed25519"]) {
    const damaged = join(mlSignature, edSignature);
    damaged[damagedPart === "mldsa" ? 0 : mlSignature.length] ^= 1;
    try {
      await verifyOpenSshCertificate(
        parseOpenSshCertificate(makeCert(damaged)),
        caKey,
        policy,
      );
    } catch (error) {
      if (
        error instanceof OpenSshCertificateError &&
        error.code === "INVALID_SIGNATURE"
      ) continue;
      throw error;
    }
    throw new Error(`Tampered hybrid ${damagedPart} signature was accepted`);
  }
});

Deno.test("verifies and rejects hybrid ML-DSA-87/P-384 signatures", async () => {
  const seed = new Uint8Array(ml_dsa87.lengths.seed!).fill(0x71);
  const { secretKey, publicKey } = ml_dsa87.keygen(seed);
  const ecPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-384" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const point = new Uint8Array(
    await crypto.subtle.exportKey("raw", ecPair.publicKey),
  );
  const packedKey = join(publicKey, string(point));
  const caKey = join(string("ssh-mldsa87-p384"), string(packedKey));
  const signed = certificatePrefix(
    "ssh-mldsa87-p384-cert",
    string(packedKey),
    caKey,
  );
  const label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
  const representative = await compositeMessage(label, signed);
  const mlSignature = ml_dsa87.sign(
    representative,
    secretKey,
    { context: new TextEncoder().encode(label) },
  );
  const ecSignature = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-384" },
      ecPair.privateKey,
      new Uint8Array(representative).buffer,
    ),
  );
  const ecWireSignature = join(
    string(unsignedMpint(ecSignature.subarray(0, 48))),
    string(unsignedMpint(ecSignature.subarray(48))),
  );
  const makeCert = (compositeSignature: Uint8Array) =>
    join(
      signed,
      string(join(string("ssh-mldsa87-p384"), string(compositeSignature))),
    );
  const compositeSignature = join(mlSignature, ecWireSignature);
  const policy = {
    type: "host" as const,
    principal: "host.example",
    now: 150n,
  };
  await verifyOpenSshCertificate(
    parseOpenSshCertificate(makeCert(compositeSignature)),
    caKey,
    policy,
  );

  const damaged = compositeSignature.slice();
  damaged[0] ^= 1;
  try {
    await verifyOpenSshCertificate(
      parseOpenSshCertificate(makeCert(damaged)),
      caKey,
      policy,
    );
  } catch (error) {
    if (
      error instanceof OpenSshCertificateError &&
      error.code === "INVALID_SIGNATURE"
    ) return;
    throw error;
  }
  throw new Error("Tampered hybrid ML-DSA component was accepted");
});

Deno.test("verifies Rust-format ML-DSA-65 and ML-DSA-87 public certificates", async () => {
  for (
    const [name, scheme] of [["ssh-mldsa-65", ml_dsa65], [
      "ssh-mldsa-87",
      ml_dsa87,
    ]] as const
  ) {
    const seed = new Uint8Array(scheme.lengths.seed!).fill(
      name.endsWith("65") ? 0x65 : 0x87,
    );
    const { secretKey, publicKey } = scheme.keygen(seed);
    const caKey = join(string(name), string(publicKey));
    const signed = certificatePrefix(
      `${name}-cert-v01@golang.org`,
      string(publicKey),
      caKey,
    );
    const signature = scheme.sign(signed, secretKey);
    const cert = join(signed, string(join(string(name), string(signature))));
    await verifyOpenSshCertificate(parseOpenSshCertificate(cert), caKey, {
      type: "host",
      principal: "host.example",
      now: 150n,
    });
  }
});
