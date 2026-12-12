import {
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
} from "npm:@noble/post-quantum@0.7.1/ml-dsa.js";
import {
  OpenSshCertificateError,
  parseOpenSshCertificate,
  verifyOpenSshCertificate,
} from "../../../jsr/x509/openssh_certificate.ts";

interface Policy {
  type: "user" | "host";
  principal: string;
  now: bigint;
}

interface Vector extends Policy {
  name: string;
  certificate: Uint8Array;
  caKey: Uint8Array;
  expected: boolean;
}

function str(input: string | Uint8Array): Uint8Array {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : input;
  const output = new Uint8Array(bytes.length + 4);
  new DataView(output.buffer).setUint32(0, bytes.length, false);
  output.set(bytes, 4);
  return output;
}

function join(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(
    parts.reduce((length, part) => length + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function uint32(value: number): Uint8Array {
  const output = new Uint8Array(4);
  new DataView(output.buffer).setUint32(0, value, false);
  return output;
}

function uint64(value: bigint): Uint8Array {
  const output = new Uint8Array(8);
  new DataView(output.buffer).setBigUint64(0, value, false);
  return output;
}

function mpint(input: Uint8Array): Uint8Array {
  let start = 0;
  while (start < input.length - 1 && input[start] === 0) start++;
  const value = input.subarray(start);
  return value[0] & 0x80 ? join(new Uint8Array([0]), value) : value;
}

function certPrefix(
  algorithm: string,
  subjectField: Uint8Array,
  caKey: Uint8Array,
  principal = "cross.example",
): Uint8Array {
  return join(
    str(algorithm),
    str(new Uint8Array([0x53, 0x53, 0x48])),
    subjectField,
    uint64(101n),
    uint32(2),
    str("interop"),
    str(str(principal)),
    uint64(10n),
    uint64(1000n),
    str(new Uint8Array()),
    str(new Uint8Array()),
    str(new Uint8Array()),
    str(caKey),
  );
}

function signedCertificate(
  prefix: Uint8Array,
  signatureAlgorithm: string,
  signature: Uint8Array,
): Uint8Array {
  return join(prefix, str(join(str(signatureAlgorithm), str(signature))));
}

function hex(input: Uint8Array): string {
  return Array.from(input, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

async function verifyJs(vector: Vector): Promise<boolean> {
  try {
    const parsed = parseOpenSshCertificate(vector.certificate);
    await verifyOpenSshCertificate(parsed, vector.caKey, {
      type: vector.type,
      principal: vector.principal,
      now: vector.now,
    });
    return true;
  } catch (error) {
    if (error instanceof OpenSshCertificateError) return false;
    throw error;
  }
}

async function buildVectors(): Promise<Vector[]> {
  const vectors: Vector[] = [];
  const add = async (
    name: string,
    prefix: Uint8Array,
    signatureAlgorithm: string,
    signature: Uint8Array,
    caKey: Uint8Array,
  ) => {
    const certificate = signedCertificate(
      prefix,
      signatureAlgorithm,
      signature,
    );
    const vector: Vector = {
      name,
      certificate,
      caKey,
      type: "host",
      principal: "cross.example",
      now: 500n,
      expected: true,
    };
    vectors.push(vector);
    const tampered = certificate.slice();
    tampered[tampered.length - 1] ^= 1;
    vectors.push({
      ...vector,
      name: `${name}:tampered`,
      certificate: tampered,
      expected: false,
    });
  };

  // RFC 4251 Ed25519 public CA and signature fields.
  const edPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ]) as CryptoKeyPair;
  const edPoint = new Uint8Array(
    await crypto.subtle.exportKey("raw", edPair.publicKey),
  );
  const edCa = join(str("ssh-ed25519"), str(edPoint));
  const edPrefix = certPrefix(
    "ssh-ed25519-cert-v01@openssh.com",
    str(new Uint8Array(32).fill(0x22)),
    edCa,
  );
  const edSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      edPair.privateKey,
      new Uint8Array(edPrefix).buffer,
    ),
  );
  await add("ed25519", edPrefix, "ssh-ed25519", edSig, edCa);

  // RSA signature is PKCS#1 v1.5 over the exact certificate prefix.
  const rsaPair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const rsaJwk = await crypto.subtle.exportKey("jwk", rsaPair.publicKey);
  if (!rsaJwk.e || !rsaJwk.n) {
    throw new Error("RSA test key export omitted a component");
  }
  const decodeBase64Url = (value: string) =>
    Uint8Array.from(
      atob(
        value.replaceAll("-", "+").replaceAll("_", "/") +
          "=".repeat((4 - value.length % 4) % 4),
      ),
      (character) => character.charCodeAt(0),
    );
  const rsaCa = join(
    str("ssh-rsa"),
    str(mpint(decodeBase64Url(rsaJwk.e))),
    str(mpint(decodeBase64Url(rsaJwk.n))),
  );
  const rsaPrefix = certPrefix(
    "ssh-ed25519-cert-v01@openssh.com",
    str(new Uint8Array(32).fill(0x23)),
    rsaCa,
  );
  const rsaSig = new Uint8Array(
    await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      rsaPair.privateKey,
      new Uint8Array(rsaPrefix).buffer,
    ),
  );
  await add("rsa-sha2-256", rsaPrefix, "rsa-sha2-256", rsaSig, rsaCa);

  // ECDSA SSH scalars are positive mpints; Web Crypto uses fixed-width r||s.
  const p256Pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const p256Point = new Uint8Array(
    await crypto.subtle.exportKey("raw", p256Pair.publicKey),
  );
  const p256Ca = join(
    str("ecdsa-sha2-nistp256"),
    str("nistp256"),
    str(p256Point),
  );
  const p256Prefix = certPrefix(
    "ssh-ed25519-cert-v01@openssh.com",
    str(new Uint8Array(32).fill(0x24)),
    p256Ca,
  );
  const p256Raw = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      p256Pair.privateKey,
      new Uint8Array(p256Prefix).buffer,
    ),
  );
  const p256Sig = join(
    str(mpint(p256Raw.subarray(0, 32))),
    str(mpint(p256Raw.subarray(32))),
  );
  await add("p256", p256Prefix, "ecdsa-sha2-nistp256", p256Sig, p256Ca);

  for (
    const curve of [
      {
        name: "P-384",
        sshName: "nistp384",
        keyAlgorithm: "ecdsa-sha2-nistp384",
        hash: "SHA-384",
        size: 48,
      },
      {
        name: "P-521",
        sshName: "nistp521",
        keyAlgorithm: "ecdsa-sha2-nistp521",
        hash: "SHA-512",
        size: 66,
      },
    ] as const
  ) {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: curve.name },
      true,
      ["sign", "verify"],
    ) as CryptoKeyPair;
    const point = new Uint8Array(
      await crypto.subtle.exportKey("raw", pair.publicKey),
    );
    const caKey = join(str(curve.keyAlgorithm), str(curve.sshName), str(point));
    const certificateAlgorithm = `${curve.keyAlgorithm}-cert-v01@openssh.com`;
    const prefix = certPrefix(
      certificateAlgorithm,
      join(str(curve.sshName), str(point)),
      caKey,
    );
    const raw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: curve.hash },
        pair.privateKey,
        new Uint8Array(prefix).buffer,
      ),
    );
    const signature = join(
      str(mpint(raw.subarray(0, curve.size))),
      str(mpint(raw.subarray(curve.size))),
    );
    await add(
      curve.name.toLowerCase(),
      prefix,
      curve.keyAlgorithm,
      signature,
      caKey,
    );
  }

  // Pure Go-vendor ML-DSA SSH certificates match the Rust verifier's names and wire fields.
  for (
    const [algorithm, scheme, certAlgorithm] of [
      ["ssh-mldsa-44", ml_dsa44, "ssh-mldsa-44-cert-v01@golang.org"],
      ["ssh-mldsa-65", ml_dsa65, "ssh-mldsa-65-cert-v01@golang.org"],
      ["ssh-mldsa-87", ml_dsa87, "ssh-mldsa-87-cert-v01@golang.org"],
    ] as const
  ) {
    const { secretKey, publicKey } = scheme.keygen(
      new Uint8Array(scheme.lengths.seed!).fill(0x41),
    );
    const caKey = join(str(algorithm), str(publicKey));
    const prefix = certPrefix(certAlgorithm, str(publicKey), caKey);
    await add(
      algorithm,
      prefix,
      algorithm,
      scheme.sign(prefix, secretKey),
      caKey,
    );
  }

  // Both components are signed and independently tampered below.
  const hybrid44 = await ml_dsa44.keygen(
    new Uint8Array(ml_dsa44.lengths.seed!).fill(0x44),
  );
  const hybrid44Ed = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const hybrid44Point = new Uint8Array(
    await crypto.subtle.exportKey("raw", hybrid44Ed.publicKey),
  );
  const hybrid44Ca = join(
    str("ssh-mldsa44-ed25519"),
    str(join(hybrid44.publicKey, hybrid44Point)),
  );
  const hybrid44Prefix = certPrefix(
    "ssh-mldsa44-ed25519-cert",
    str(join(hybrid44.publicKey, hybrid44Point)),
    hybrid44Ca,
  );
  const label44 = "COMPSIG-MLDSA44-Ed25519-SHA512";
  const message44 = await compositeMessage(label44, hybrid44Prefix);
  const signature44 = join(
    ml_dsa44.sign(message44, hybrid44.secretKey, {
      context: new TextEncoder().encode(label44),
    }),
    new Uint8Array(
      await crypto.subtle.sign(
        { name: "Ed25519" },
        hybrid44Ed.privateKey,
        new Uint8Array(message44).buffer,
      ),
    ),
  );
  await add(
    "hybrid-44-ed25519",
    hybrid44Prefix,
    "ssh-mldsa44-ed25519",
    signature44,
    hybrid44Ca,
  );
  const hybrid44BadMl = signature44.slice();
  hybrid44BadMl[0] ^= 1;
  vectors.push({
    name: "hybrid-44-ed25519:tampered-mldsa",
    certificate: signedCertificate(
      hybrid44Prefix,
      "ssh-mldsa44-ed25519",
      hybrid44BadMl,
    ),
    caKey: hybrid44Ca,
    type: "host",
    principal: "cross.example",
    now: 500n,
    expected: false,
  });

  const hybrid87 = await ml_dsa87.keygen(
    new Uint8Array(ml_dsa87.lengths.seed!).fill(0x87),
  );
  const hybrid87Ec = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-384" },
    true,
    ["sign", "verify"],
  ) as CryptoKeyPair;
  const hybrid87Point = new Uint8Array(
    await crypto.subtle.exportKey("raw", hybrid87Ec.publicKey),
  );
  const hybrid87Packed = join(hybrid87.publicKey, str(hybrid87Point));
  const hybrid87Ca = join(str("ssh-mldsa87-p384"), str(hybrid87Packed));
  const hybrid87Prefix = certPrefix(
    "ssh-mldsa87-p384-cert",
    str(hybrid87Packed),
    hybrid87Ca,
  );
  const label87 = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
  const message87 = await compositeMessage(label87, hybrid87Prefix);
  const mldsa87Sig = ml_dsa87.sign(
    message87,
    hybrid87.secretKey,
    { context: new TextEncoder().encode(label87) },
  );
  const p384Raw = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-384" },
      hybrid87Ec.privateKey,
      new Uint8Array(message87).buffer,
    ),
  );
  const p384Sig = join(
    str(mpint(p384Raw.subarray(0, 48))),
    str(mpint(p384Raw.subarray(48))),
  );
  await add(
    "hybrid-87-p384",
    hybrid87Prefix,
    "ssh-mldsa87-p384",
    join(mldsa87Sig, p384Sig),
    hybrid87Ca,
  );

  // Policy and supplied-CA checks must agree in both implementations.
  vectors.push({
    ...vectors[0],
    name: "wrong-principal",
    principal: "other.example",
    expected: false,
  });
  vectors.push({ ...vectors[0], name: "expired", now: 1000n, expected: false });
  vectors.push({
    ...vectors[0],
    name: "wrong-ca",
    caKey: join(str("ssh-ed25519"), str(new Uint8Array(32).fill(0x99))),
    expected: false,
  });
  return vectors;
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

Deno.test("matches Rust rs-x509 8ddc9b0 decisions on ephemeral public SSH certificate vectors", async () => {
  const vectors = await buildVectors();
  const rustDirectory = await Deno.makeTempDir({ prefix: "x509-ssh-interop-" });
  try {
    const interopDirectory = await Deno.realPath(new URL(".", import.meta.url));
    const command = new Deno.Command("rustup", {
      args: [
        "run",
        "1.100.0",
        "cargo",
        "run",
        "--quiet",
        "--locked",
        "--manifest-path",
        `${interopDirectory}/Cargo.toml`,
      ],
      cwd: interopDirectory,
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
      env: {
        CARGO_TARGET_DIR: `${rustDirectory}/target`,
      },
    }).spawn();
    const input = vectors.map((vector) =>
      [
        hex(vector.certificate),
        hex(vector.caKey),
        vector.type,
        hex(new TextEncoder().encode(vector.principal)),
        vector.now.toString(),
      ].join("\t")
    ).join("\n") + "\n";
    const writer = command.stdin.getWriter();
    let inputError: unknown;
    try {
      await writer.write(new TextEncoder().encode(input));
      await writer.close();
    } catch (error) {
      inputError = error;
    }
    const result = await command.output();
    if (!result.success) {
      throw new Error(`Rust verifier failed to run (exit ${result.code})`);
    }
    if (inputError) throw inputError;
    const rustDecisions = new TextDecoder().decode(result.stdout).trim().split(
      "\n",
    );
    if (rustDecisions.length !== vectors.length) {
      throw new Error("Rust verifier returned an incomplete result set");
    }
    for (const [index, vector] of vectors.entries()) {
      const jsAccepted = await verifyJs(vector);
      const rustAccepted = rustDecisions[index] === "accepted";
      if (
        rustDecisions[index] !== "accepted" &&
        rustDecisions[index] !== "rejected"
      ) {
        throw new Error(
          `Rust verifier returned malformed result for ${vector.name}`,
        );
      }
      if (jsAccepted !== rustAccepted || jsAccepted !== vector.expected) {
        throw new Error(
          `${vector.name}: expected ${vector.expected}, JS returned ${jsAccepted}, Rust returned ${rustAccepted}`,
        );
      }
    }
  } finally {
    await Deno.remove(rustDirectory, { recursive: true });
  }
});
