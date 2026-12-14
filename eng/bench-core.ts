/**
 * Portable, zero-dependency benchmark core for the four js-crypto packages
 * (`crypto`, `age`, `keepass`, `x509`).
 *
 * Runs unchanged on vjs, vjs-lite, bun, node, and deno. The file is plain
 * JavaScript with JSDoc notes only (the erasable-syntax subset), so every
 * runtime executes the identical source: vjs/vjs-lite/bun/deno run it
 * directly and Node >= 22 strips the (absent) types. It has no imports in
 * this file by design.
 *
 * The orchestrator (`eng/bench.vts`) bundles each shipped npm ESM entry
 * (`npm/<area>/<file>.js`) into `.build/bench/packages/<area>/<file>.js`
 * with `bun build --target browser --packages bundle`. That makes every
 * dependency (noble, peculiar, age-encryption, ...) part of one plain ESM
 * file, so all five runtimes load the exact same built modules with no npm
 * resolution, import maps, or Node globals required. Benchmarking the npm
 * twins (the published build output) mirrors the js-std harness.
 *
 * Every fixture is synthetic public data: fixed byte patterns, a public
 * self-signed test certificate generated for this benchmark, a fixed
 * 32-byte composite key, and synthetic XML/OpenSSH blobs. No credential,
 * secret, or private key is read or written.
 *
 * Runner semantics (fast tier): warm up for >= 30 ms or 200 iterations,
 * calibrate a batch size by doubling until a batch takes >= 40 ms, then
 * measure K = 5 batches. Headline rate is the median batch ops/sec;
 * p50/p95 are batch-normalised per-op latencies in microseconds. Byte
 * cases also report MiB/s from the declared payload size. Every result is
 * folded into a sink checksum so engines cannot dead-code-eliminate pure
 * functions. Heap/RSS deltas are reported only where the runtime genuinely
 * exposes them; everywhere else they are `null`, never estimated.
 *
 * Modes (VaelJS trailing CLI args are unreliable, issue 0001):
 *   BENCH_MODE=hot                 measure every case (default)
 *   BENCH_MODE=cold BENCH_PKG=<e>  import one built entry and print its
 *                                  cold-import wall time as `BENCH_COLD …`
 *   BENCH_PACKAGES=crypto,x509     restrict hot cases to named areas
 *   BENCH_TIER=fast|slow           slow raises warmup/calibration/K budgets
 *
 * The `x509` brief asked for `parseOpenSshPublicKey`; that symbol is not
 * exported by this package. The OpenSSH case measures the exported
 * `parseOpenSshCertificate` parser instead, and the report says so.
 */

const ENTRY_PATHS = {
  "crypto": "../packages/crypto/mod.js",
  "crypto/shamir": "../packages/crypto/shamir.js",
  "crypto/stream_ciphers": "../packages/crypto/stream_ciphers.js",
  "crypto/dotnet-envelope": "../packages/crypto/dotnet_envelope.js",
  "crypto/kdbx-primitives": "../packages/crypto/kdbx_primitives.js",
  "age": "../packages/age/mod.js",
  "keepass": "../packages/keepass/mod.js",
  "x509": "../packages/x509/mod.js",
  "x509/pem": "../packages/x509/pem.js",
  "x509/oids": "../packages/x509/oids.js",
};

const AREAS = ["crypto", "age", "keepass", "x509"];

/** Entries loaded for hot measurement, per area. */
const HOT_ENTRIES = {
  crypto: ["crypto"],
  age: ["age"],
  keepass: ["keepass"],
  x509: ["x509", "x509/pem"],
};

/**
 * Fixed DER of a synthetic, public self-signed ECDSA P-256 certificate
 * (`CN=bench.example`, generated once for this harness). Public test data
 * only; it carries no private key and is not trusted by anything.
 */
const FIXTURE_CERT_BASE64 =
  "MIIBajCCARGgAwIBAgIQc+a9WqXPlW5jHbkkCHnGajAKBggqhkjOPQQDAjAYMRYwFAYDVQQDEw1iZW5jaC5leGFtcGxlMB4XDTI2MTIxNDAwMDg1NFoXDTI3MDMxNDAwMDg1NFowGDEWMBQGA1UEAxMNYmVuY2guZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLizYMRsuCUq09nv+isVnTYVfa7rUlGxVFxFTmAyKNnHwYaWqNFEeDL7Z6ytSlap0AG9nJVkwH0mlF9RG3a794GjPTA7MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMBgGA1UdEQQRMA+CDWJlbmNoLmV4YW1wbGUwCgYIKoZIzj0EAwIDRwAwRAIgMUVP5uud6M5y+v2d1YEu1fOCy674Yqa88JFSsARHIMgCIAgU8zyrgCx9Z5ubfumUx0Jck+4pa6EUENWXlxzjaLnK";

// ---------------------------------------------------------------------------
// Portable helpers (no imports).
// ---------------------------------------------------------------------------

/**
 * Read one environment variable through whichever channel the executing
 * runtime exposes: `process.env`, VaelJS's sanctioned `vael:env` built-in,
 * or `Deno.env`.
 *
 * @param {string} name
 * @returns {string | undefined}
 */
function envGet(name) {
  const g = globalThis;
  const proc = g.process;
  if (proc && typeof proc === "object" && proc.env) {
    const value = proc.env[name];
    if (value !== undefined) return value;
  }
  const vael = g.Vael;
  if (vael && typeof vael.getBuiltInModule === "function") {
    try {
      const mod = vael.getBuiltInModule("vael:env");
      if (mod && typeof mod.get === "function") {
        const value = mod.get(name);
        if (typeof value === "string") return value;
      }
    } catch {
      // not a VaelJS runtime; nothing more to try
    }
  }
  const deno = g.Deno;
  if (deno && typeof deno.env?.get === "function") {
    try {
      const value = deno.env.get(name);
      if (value !== undefined) return value;
    } catch {
      // permission-denied or absent; fall through
    }
  }
  return undefined;
}

/**
 * Identify the executing runtime. vjs and vjs-lite are indistinguishable
 * from inside (by design); the orchestrator labels the lane it spawned.
 *
 * @returns {{ name: string, version: string | null }}
 */
function detectRuntime() {
  const g = globalThis;
  if (g.Bun && typeof g.Bun === "object") {
    return { name: "bun", version: typeof g.Bun.version === "string" ? g.Bun.version : null };
  }
  if (g.Deno && typeof g.Deno === "object") {
    return { name: "deno", version: typeof g.Deno.version?.deno === "string" ? g.Deno.version.deno : null };
  }
  if (g.Vael && typeof g.Vael === "object") {
    return { name: "vjs", version: null };
  }
  const proc = g.process;
  if (proc && typeof proc === "object" && typeof proc.version === "string") {
    return { name: "node", version: proc.version };
  }
  return { name: "unknown", version: null };
}

/**
 * Current heap and RSS usage where the runtime genuinely exposes it.
 * `null` fields stay `null`; nothing is estimated.
 *
 * @returns {{ heap: number | null, rss: number | null }}
 */
function memoryUsage() {
  const g = globalThis;
  const proc = g.process;
  if (proc && typeof proc.memoryUsage === "function") {
    try {
      const usage = proc.memoryUsage();
      if (usage && typeof usage === "object") {
        return {
          heap: typeof usage.heapUsed === "number" ? usage.heapUsed : null,
          rss: typeof usage.rss === "number" ? usage.rss : null,
        };
      }
    } catch {
      // try the next channel
    }
  }
  const deno = g.Deno;
  if (deno && typeof deno.memoryUsage === "function") {
    try {
      const usage = deno.memoryUsage();
      if (usage && typeof usage === "object") {
        return {
          heap: typeof usage.heapUsed === "number" ? usage.heapUsed : null,
          rss: typeof usage.rss === "number" ? usage.rss : null,
        };
      }
    } catch {
      // fall through
    }
  }
  const perf = g.performance?.memory;
  if (perf && typeof perf.usedJSHeapSize === "number") {
    return { heap: perf.usedJSHeapSize, rss: null };
  }
  return { heap: null, rss: null };
}

/**
 * Cheap allocation-free hash of a case result for the sink checksum.
 *
 * @param {unknown} value
 * @returns {number}
 */
function hashValue(value) {
  if (typeof value === "number") {
    if (value !== value) return 0x7fc00000;
    return value | 0;
  }
  if (typeof value === "string") {
    const len = value.length;
    if (len === 0) return 0;
    return (len ^ value.charCodeAt(0) ^ value.charCodeAt(len >> 1) ^ value.charCodeAt(len - 1)) | 0;
  }
  if (typeof value === "boolean") return value ? 1 : 0;
  if (typeof value === "bigint") return Number(value & 0xffffffffn) | 0;
  if (value !== null && typeof value === "object") {
    const len = value.length;
    if (typeof len === "number") {
      let hash = len | 0;
      if (len > 0) {
        const first = value[0];
        if (typeof first === "number") hash ^= first | 0;
      }
      return hash;
    }
  }
  return 0x9e3779b9;
}

/**
 * @param {number} acc
 * @param {unknown} value
 * @returns {number}
 */
function fold(acc, value) {
  return (((acc << 5) - acc) ^ hashValue(value)) >>> 0;
}

/**
 * @param {number[]} values
 * @returns {number}
 */
function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/**
 * Nearest-rank percentile.
 *
 * @param {number[]} values
 * @param {number} percentile 0..100
 * @returns {number}
 */
function percentile(values, percentile) {
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.min(sorted.length - 1, Math.max(0, Math.ceil((percentile / 100) * sorted.length) - 1));
  return sorted[rank];
}

// ---------------------------------------------------------------------------
// Synthetic fixtures and small encoders (no Buffer, no atob).
// ---------------------------------------------------------------------------

/** Deterministic synthetic payload bytes. Not secret; no RNG. */
function payload(size) {
  const bytes = new Uint8Array(size);
  let state = 0x9e3779b9;
  for (let i = 0; i < size; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    bytes[i] = (state >>> 24) & 0xff;
  }
  return bytes;
}

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Minimal standard base64 encoder for synthetic UUIDs/fixtures. */
function base64Encode(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += BASE64_ALPHABET[(n >> 18) & 63];
    out += BASE64_ALPHABET[(n >> 12) & 63];
    out += i + 1 < bytes.length ? BASE64_ALPHABET[(n >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? BASE64_ALPHABET[n & 63] : "=";
  }
  return out;
}

/** Minimal standard base64 decoder (fixtures only; no atob dependency). */
function base64Decode(text) {
  const clean = text.replace(/[^A-Za-z0-9+/=]/g, "");
  const bytes = [];
  for (let i = 0; i < clean.length; i += 4) {
    const n =
      (BASE64_ALPHABET.indexOf(clean[i]) << 18) |
      (BASE64_ALPHABET.indexOf(clean[i + 1]) << 12) |
      ((clean[i + 2] === "=" ? 0 : BASE64_ALPHABET.indexOf(clean[i + 2])) << 6) |
      (clean[i + 3] === "=" ? 0 : BASE64_ALPHABET.indexOf(clean[i + 3]));
    bytes.push((n >> 16) & 0xff);
    if (clean[i + 2] !== "=" && i + 2 < clean.length) bytes.push((n >> 8) & 0xff);
    if (clean[i + 3] !== "=" && i + 3 < clean.length) bytes.push(n & 0xff);
  }
  return Uint8Array.from(bytes);
}

/** Wrap DER content in a definite-length TLV. */
function derWrap(tag, body) {
  const length = body.length;
  let header;
  if (length < 128) header = new Uint8Array([tag, length]);
  else if (length < 256) header = new Uint8Array([tag, 0x81, length]);
  else header = new Uint8Array([tag, 0x82, (length >> 8) & 0xff, length & 0xff]);
  const out = new Uint8Array(header.length + length);
  out.set(header);
  out.set(body, header.length);
  return out;
}

/** A valid ~4 KiB DER blob: SEQUENCE { OCTET STRING payload }. */
function syntheticDer4KiB() {
  return derWrap(0x30, derWrap(0x04, payload(4000)));
}

/** Synthetic 50-entry KeePass XML (public fixture data). */
function syntheticKeePassXml(entryCount) {
  const entries = [];
  for (let i = 0; i < entryCount; i++) {
    const uuid = base64Encode(new Uint8Array(16).fill((i % 250) + 1));
    entries.push(
      "<Entry><UUID>" + uuid + "</UUID>" +
        "<String><Key>Title</Key><Value>entry-" + i + "</Value></String>" +
        "<String><Key>UserName</Key><Value>user-" + i + "</Value></String>" +
        "<String><Key>URL</Key><Value>https://example.test/" + i + "</Value></String>" +
        "<String><Key>Notes</Key><Value>synthetic notes " + i + "</Value></String></Entry>",
    );
  }
  return (
    "<KeePassFile><Meta><Generator>js-crypto-bench</Generator></Meta><Root>" +
    "<Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name>" +
    "<Group><UUID>AQAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Bench</Name>" +
    entries.join("") +
    "</Group></Group></Root></KeePassFile>"
  );
}

function sshString(value) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

function concatBytes(parts) {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function sshU32(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function sshU64(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, false);
  return out;
}

/**
 * Synthetic public OpenSSH host certificate (Ed25519 CA blob with an
 * all-zero synthetic signature). Parsing only; verification is not run.
 */
function syntheticOpenSshCertificate() {
  const caKey = concatBytes([sshString("ssh-ed25519"), sshString(new Uint8Array(32).fill(7))]);
  const signature = concatBytes([sshString("ssh-ed25519"), sshString(new Uint8Array(64))]);
  const signed = concatBytes([
    sshString("ssh-ed25519-cert-v01@openssh.com"),
    sshString(new Uint8Array([1])),
    sshString(new Uint8Array(32).fill(9)),
    sshU64(12n),
    sshU32(2),
    sshString("bench"),
    sshString(sshString("host.example")),
    sshU64(100n),
    sshU64(200n),
    sshString(new Uint8Array()),
    sshString(new Uint8Array()),
    sshString(new Uint8Array()),
    sshString(caKey),
  ]);
  return concatBytes([signed, sshString(signature)]);
}

// ---------------------------------------------------------------------------
// Case registry.
// ---------------------------------------------------------------------------

/**
 * @param {Record<string, any>} mods built entry id -> module namespace
 * @returns {Array<object>}
 */
function buildCases(mods) {
  const cases = [];
  const add = (definition) => cases.push(definition);

  // -- crypto ---------------------------------------------------------------
  add({
    pkg: "crypto",
    module: "crypto",
    name: "sha256-64kib",
    bytes: 65_536,
    async: false,
    setup: (m) => ({ m: m.crypto, data: payload(65_536) }),
    run: (s) => {
      const digest = s.m.sha256Sync(s.data);
      return digest[0] + digest[digest.length - 1];
    },
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "sha512-64kib",
    bytes: 65_536,
    async: false,
    setup: (m) => ({ m: m.crypto, data: payload(65_536) }),
    run: (s) => {
      const digest = s.m.sha512Sync(s.data);
      return digest[0] + digest[digest.length - 1];
    },
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "hmac-sha256-4kib",
    bytes: 4_096,
    async: false,
    setup: (m) => ({ m: m.crypto, key: new Uint8Array(32).fill(0x11), data: payload(4_096) }),
    run: (s) => {
      const mac = s.m.hmacSha256(s.key, s.data);
      return mac[0] + mac[mac.length - 1];
    },
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "chacha20-stream-cipher-64kib",
    bytes: 65_536,
    async: false,
    setup: (m) => ({
      cipher: new m.crypto.ChaCha20StreamCipher(new Uint8Array(32).fill(1), new Uint8Array(12).fill(2)),
      data: payload(65_536),
    }),
    run: (s) => {
      s.cipher.transform(s.data);
      return s.data[0];
    },
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "salsa20-stream-cipher-64kib",
    bytes: 65_536,
    async: false,
    setup: (m) => ({
      cipher: new m.crypto.Salsa20StreamCipher(new Uint8Array(32).fill(3), new Uint8Array(8).fill(4)),
      data: payload(65_536),
    }),
    run: (s) => {
      s.cipher.transform(s.data);
      return s.data[0];
    },
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "shamir-split-32b-3of5",
    bytes: null,
    async: false,
    setup: (m) => ({ m: m.crypto, secret: payload(32) }),
    run: (s) => {
      const shares = s.m.shamirSplit(s.secret, 3, 5);
      return shares.length + shares[0].value[0];
    },
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "shamir-combine-32b-3of5",
    bytes: null,
    async: false,
    setup: (m) => ({ m: m.crypto, shares: m.crypto.shamirSplit(payload(32), 3, 5).slice(0, 3) }),
    run: (s) => s.m.shamirCombine(s.shares)[0],
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "dotnet-aes-gcm-envelope-seal-4kib",
    bytes: 4_096,
    async: true,
    setup: (m) => ({ m: m.crypto, password: new Uint8Array(16).fill(9), plaintext: payload(4_096) }),
    run: async (s) => (await s.m.encryptDotNetAesGcm(s.password, s.plaintext)).length,
  });
  add({
    pkg: "crypto",
    module: "crypto",
    name: "dotnet-aes-gcm-envelope-open-4kib",
    bytes: 4_096,
    async: true,
    setup: async (m) => ({
      m: m.crypto,
      password: new Uint8Array(16).fill(9),
      envelope: await m.crypto.encryptDotNetAesGcm(new Uint8Array(16).fill(9), payload(4_096)),
    }),
    run: async (s) => (await s.m.decryptDotNetAesGcm(s.password, s.envelope)).length,
  });

  // -- age ------------------------------------------------------------------
  add({
    pkg: "age",
    module: "age",
    name: "generate-identity-x25519",
    bytes: null,
    async: true,
    setup: (m) => ({ m: m.age }),
    run: async (s) => (await s.m.generateIdentity({ algorithm: "x25519" })).recipient.length,
  });
  add({
    pkg: "age",
    module: "age",
    name: "generate-identity-mlkem768x25519",
    bytes: null,
    async: true,
    setup: (m) => ({ m: m.age }),
    run: async (s) => (await s.m.generateIdentity({ algorithm: "mlkem768x25519" })).recipient.length,
  });

  const ageCases = [
    { algorithm: "x25519", size: 4_096, label: "4kib" },
    { algorithm: "x25519", size: 65_536, label: "64kib" },
    { algorithm: "mlkem768x25519", size: 4_096, label: "4kib" },
  ];
  for (const spec of ageCases) {
    const suffix = spec.algorithm === "x25519" ? "x25519" : "mlkem768x25519";
    add({
      pkg: "age",
      module: "age",
      name: "encrypt-" + suffix + "-" + spec.label,
      bytes: spec.size,
      async: true,
      setup: async (m) => {
        const identity = await m.age.generateIdentity({ algorithm: spec.algorithm });
        return { m: m.age, identity, plaintext: payload(spec.size) };
      },
      run: async (s) => (await s.m.encrypt(s.identity.recipient, s.plaintext)).length,
    });
    add({
      pkg: "age",
      module: "age",
      name: "decrypt-" + suffix + "-" + spec.label,
      bytes: spec.size,
      async: true,
      setup: async (m) => {
        const identity = await m.age.generateIdentity({ algorithm: spec.algorithm });
        const plaintext = payload(spec.size);
        return { m: m.age, identity, ciphertext: await m.age.encrypt(identity.recipient, plaintext) };
      },
      run: async (s) => (await s.m.decrypt(s.identity.identity, s.ciphertext)).length,
    });
  }
  add({
    pkg: "age",
    module: "age",
    name: "inspect-header-only-x25519-64kib",
    bytes: null,
    async: false,
    setup: async (m) => {
      const identity = await m.age.generateIdentity({ algorithm: "x25519" });
      return { m: m.age, ciphertext: await m.age.encrypt(identity.recipient, payload(65_536)) };
    },
    run: (s) => {
      const info = s.m.inspect(s.ciphertext);
      return info.stanzaCount + info.stanzaTypes.length + (info.postQuantumStatus === "no" ? 1 : 0);
    },
  });

  // -- keepass --------------------------------------------------------------
  const keepass = mods.keepass;
  const otpSecret20 = new Uint8Array(20).fill(5);
  const otpSecret32 = new Uint8Array(32).fill(6);
  const otpText20 = m_base32(otpSecret20);
  const totpTime = 1_700_000_000_000;
  const totpCode = keepass ? keepass.totp(otpSecret20, totpTime) : "";
  const totpCode256 = keepass ? keepass.totp(otpSecret32, totpTime, { algorithm: "SHA256" }) : "";
  const otpUriText = keepass
    ? keepass.formatOtpUri({
        type: "totp",
        secret: otpText20,
        label: "bench@example.com",
        issuer: "Bench",
        algorithm: "SHA1",
        digits: 6,
        period: 30,
      })
    : "";
  add({
    pkg: "keepass",
    module: "keepass",
    name: "hotp-sha1",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.keepass, secret: otpSecret20, counter: 1n }),
    run: (s) => s.m.hotp(s.secret, s.counter).length,
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "hotp-sha256",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.keepass, secret: otpSecret32, counter: 1n }),
    run: (s) => s.m.hotp(s.secret, s.counter, { algorithm: "SHA256" }).length,
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "totp-sha1",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.keepass, secret: otpSecret20, time: totpTime }),
    run: (s) => s.m.totp(s.secret, s.time).length,
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "totp-sha256",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.keepass, secret: otpSecret32, time: totpTime }),
    run: (s) => s.m.totp(s.secret, s.time, { algorithm: "SHA256" }).length,
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "verify-totp-sha1",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.keepass, secret: otpSecret20, time: totpTime, code: totpCode }),
    run: (s) => (s.m.verifyTotp(s.code, s.secret, s.time) ? 1 : 0),
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "verify-totp-sha256",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.keepass, secret: otpSecret32, time: totpTime, code: totpCode256 }),
    run: (s) => (s.m.verifyTotp(s.code, s.secret, s.time, { algorithm: "SHA256" }) ? 1 : 0),
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "format-otpauth-uri",
    bytes: null,
    async: false,
    setup: () => ({
      m: mods.keepass,
      otp: {
        type: "totp",
        secret: otpText20,
        label: "bench@example.com",
        issuer: "Bench",
        algorithm: "SHA1",
        digits: 6,
        period: 30,
      },
    }),
    run: (s) => s.m.formatOtpUri(s.otp).length,
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "parse-otpauth-uri",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.keepass, uri: otpUriText }),
    run: (s) => s.m.parseOtpUri(s.uri).label.length,
  });

  const xmlText = syntheticKeePassXml(50);
  add({
    pkg: "keepass",
    module: "keepass",
    name: "kdbx-xml-import-50-entries",
    bytes: xmlText.length,
    async: true,
    setup: () => ({ m: mods.keepass, xml: xmlText }),
    run: async (s) => (await s.m.importXml(s.xml)).root.entries.length,
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "kdbx-xml-export-50-entries",
    bytes: xmlText.length,
    async: false,
    setup: async () => ({ m: mods.keepass, semantic: await mods.keepass.importXml(xmlText) }),
    run: (s) => s.m.exportXml(s.semantic).length,
  });

  const kdbxKey = new Uint8Array(32).fill(7);
  const kdbxProfile = {
    version: 1,
    formatVersion: "4.1",
    kdf: { kind: "aes-kdf", rounds: 1 },
    cipher: "aes-256-cbc",
    compression: "none",
    streamId: 2,
  };
  const syntheticDatabase = () => {
    const db = new mods.keepass.Database();
    db.meta.protectTitle = false;
    for (let i = 0; i < 50; i++) {
      const entry = new mods.keepass.Entry("entry-" + i);
      entry.username = "user-" + i;
      entry.url = "https://example.test/" + i;
      db.root.entries.push(entry);
    }
    return db;
  };
  add({
    pkg: "keepass",
    module: "keepass",
    name: "kdbx4-save-fast-kdf",
    bytes: null,
    async: true,
    setup: () => ({ m: mods.keepass, database: syntheticDatabase(), key: kdbxKey, profile: kdbxProfile }),
    run: async (s) => (await s.m.saveDatabase(s.database, s.key, s.profile)).length,
  });
  add({
    pkg: "keepass",
    module: "keepass",
    name: "kdbx4-open-fast-kdf",
    bytes: null,
    async: true,
    setup: async () => ({
      m: mods.keepass,
      key: kdbxKey,
      bytes: await mods.keepass.saveDatabase(syntheticDatabase(), kdbxKey, kdbxProfile),
    }),
    run: async (s) => {
      const opened = await s.m.openDatabase(s.bytes, s.key);
      const count = opened.database.root.entries.length;
      opened.database.dispose();
      return count;
    },
  });

  // -- x509 -----------------------------------------------------------------
  const der4KiB = syntheticDer4KiB();
  const pemModule = mods["x509/pem"];
  const pemText = pemModule ? pemModule.encodePem("CERTIFICATE", der4KiB) : "";
  const certificateDer = base64Decode(FIXTURE_CERT_BASE64);
  const openSshCertificate = syntheticOpenSshCertificate();
  add({
    pkg: "x509",
    module: "x509/pem",
    name: "pem-encode-4kib-der",
    bytes: 4_096,
    async: false,
    setup: () => ({ m: mods["x509/pem"], der: der4KiB }),
    run: (s) => s.m.encodePem("CERTIFICATE", s.der).length,
  });
  add({
    pkg: "x509",
    module: "x509/pem",
    name: "pem-decode-4kib-der",
    bytes: 4_096,
    async: false,
    setup: () => ({ m: mods["x509/pem"], text: pemText }),
    run: (s) => s.m.decodePem(s.text).der.length,
  });
  add({
    pkg: "x509",
    module: "x509",
    name: "parse-certificate-synthetic",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.x509, der: certificateDer }),
    run: (s) => {
      const info = s.m.parseCertificate(s.der);
      return info.subject.length + info.signatureAlgorithm.length;
    },
  });
  add({
    pkg: "x509",
    module: "x509",
    name: "certificate-sha256-synthetic",
    bytes: null,
    async: true,
    setup: () => ({ m: mods.x509, der: certificateDer }),
    run: async (s) => (await s.m.certificateSha256(s.der)).length,
  });
  add({
    pkg: "x509",
    module: "x509",
    name: "parse-openssh-certificate-synthetic",
    bytes: null,
    async: false,
    setup: () => ({ m: mods.x509, cert: openSshCertificate }),
    run: (s) => {
      const parsed = s.m.parseOpenSshCertificate(s.cert);
      return parsed.principals.length + parsed.keyId.length;
    },
  });

  return cases;
}

/** Minimal unpadded Base32 used only to build OTP URI fixtures. */
function m_base32(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

// ---------------------------------------------------------------------------
// Runner.
// ---------------------------------------------------------------------------

/**
 * Run one case through warmup, calibration, and measurement.
 *
 * @param {object} benchCase
 * @param {Record<string, any>} mods
 * @param {{ warmupMs: number, calibMs: number, batches: number }} budget
 */
async function runCase(benchCase, mods, budget) {
  const state = await benchCase.setup(mods);
  const run = benchCase.run;
  let sink = 0;

  const runBatch = benchCase.async
    ? async (count) => {
        for (let i = 0; i < count; i++) sink = fold(sink, await run(state));
      }
    : (count) => {
        for (let i = 0; i < count; i++) sink = fold(sink, run(state));
      };

  // Warmup: >= 30 ms or 200 iterations, whichever comes first.
  const warmupStart = performance.now();
  for (let i = 0; i < 200; i++) {
    await runBatch(1);
    if (performance.now() - warmupStart >= budget.warmupMs) break;
  }

  // Calibrate: double the batch until one batch takes >= calibMs.
  const maxBatch = benchCase.async ? 1 << 16 : 1 << 22;
  let batch = 1;
  for (;;) {
    const start = performance.now();
    await runBatch(batch);
    const elapsed = performance.now() - start;
    if (elapsed >= budget.calibMs || batch >= maxBatch) break;
    batch *= 2;
  }

  const before = memoryUsage();
  const opsPerSecSamples = [];
  const perOpUsSamples = [];
  for (let b = 0; b < budget.batches; b++) {
    const start = performance.now();
    await runBatch(batch);
    const elapsedMs = performance.now() - start;
    opsPerSecSamples.push((batch / elapsedMs) * 1000);
    perOpUsSamples.push((elapsedMs * 1000) / batch);
  }
  const after = memoryUsage();

  const opsPerSec = median(opsPerSecSamples);
  return {
    package: benchCase.pkg,
    module: benchCase.module,
    case: benchCase.name,
    status: "ok",
    opsPerSec,
    p50Us: percentile(perOpUsSamples, 50),
    p95Us: percentile(perOpUsSamples, 95),
    mibPerSec: benchCase.bytes ? (opsPerSec * benchCase.bytes) / 1_048_576 : null,
    payloadBytes: benchCase.bytes,
    heapDeltaBytes: before.heap !== null && after.heap !== null ? after.heap - before.heap : null,
    rssDeltaBytes: before.rss !== null && after.rss !== null ? after.rss - before.rss : null,
    batchSize: batch,
    sink,
  };
}

/**
 * Entry point. See the file header for mode selection.
 */
async function main() {
  const mode = envGet("BENCH_MODE") ?? "hot";
  const tier = envGet("BENCH_TIER") ?? "fast";
  if (tier !== "fast" && tier !== "slow") throw new Error("BENCH_TIER must be fast or slow");

  if (mode === "cold") {
    const entry = envGet("BENCH_PKG");
    if (!entry || !(entry in ENTRY_PATHS)) {
      throw new Error(`BENCH_PKG must be one of: ${Object.keys(ENTRY_PATHS).join(", ")}`);
    }
    const start = performance.now();
    const mod = await import(ENTRY_PATHS[entry]);
    const coldImportMs = performance.now() - start;
    console.log(
      `BENCH_COLD ${JSON.stringify({
        entry,
        coldImportMs,
        exports: Object.keys(mod).length,
        runtime: detectRuntime(),
      })}`,
    );
    return;
  }
  if (mode !== "hot") throw new Error("BENCH_MODE must be hot or cold");

  const wanted = (envGet("BENCH_PACKAGES") ?? "")
    .split(",")
    .map((name) => name.trim())
    .filter((name) => name.length > 0);
  const areas = wanted.length > 0 ? wanted : [...AREAS];
  for (const area of areas) {
    if (!AREAS.includes(area)) throw new Error(`unknown BENCH_PACKAGES entry: ${area}`);
  }

  const mods = {};
  for (const area of areas) {
    for (const entry of HOT_ENTRIES[area]) {
      mods[entry] = await import(ENTRY_PATHS[entry]);
    }
  }

  const budget = tier === "slow"
    ? { warmupMs: 60, calibMs: 150, batches: 9 }
    : { warmupMs: 30, calibMs: 40, batches: 5 };

  const allCases = buildCases(mods);
  const results = [];
  for (const benchCase of allCases) {
    if (!areas.includes(benchCase.pkg)) continue;
    try {
      results.push(await runCase(benchCase, mods, budget));
    } catch (error) {
      results.push({
        package: benchCase.pkg,
        module: benchCase.module,
        case: benchCase.name,
        status: "error",
        error: error instanceof Error ? `${error.name}: ${error.message}`.slice(0, 300) : String(error).slice(0, 300),
        opsPerSec: null,
        p50Us: null,
        p95Us: null,
        mibPerSec: null,
        payloadBytes: benchCase.bytes,
        heapDeltaBytes: null,
        rssDeltaBytes: null,
        batchSize: null,
        sink: null,
      });
    }
  }

  console.log(
    `BENCH_JSON ${JSON.stringify({
      schema: 1,
      tier,
      runtime: detectRuntime(),
      areas,
      results,
    })}`,
  );
}

await main();
