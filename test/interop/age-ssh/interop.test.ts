import { Encrypter } from "age-encryption";
import { SshRecipient } from "../../../jsr/age/ssh_recipient.ts";

const rustCommit = "29bc07a2fb634d34f526fb79acf723669234f268";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

Deno.test("age SSH JS ciphertext decrypts with pinned Rust implementation", async () => {
  const rustAgeDir = Deno.env.get("RS_AGE_DIR");
  const cargoHome = Deno.env.get("CARGO_HOME");
  if (!rustAgeDir || !cargoHome) {
    throw new Error(
      "Set RS_AGE_DIR and CARGO_HOME for the opt-in Rust interop test.",
    );
  }

  const revision = await new Deno.Command("git", {
    args: ["-C", rustAgeDir, "rev-parse", "HEAD"],
    stdout: "piped",
    stderr: "null",
  }).output();
  if (decoder.decode(revision.stdout).trim() !== rustCommit) {
    throw new Error(`Rust interop requires rs-age ${rustCommit}.`);
  }

  const tempDir = await Deno.makeTempDir({ prefix: "age-ssh-interop-" });
  try {
    await Deno.mkdir(`${tempDir}/src`);
    await Deno.writeTextFile(
      `${tempDir}/Cargo.toml`,
      cargoManifest(rustAgeDir),
    );
    await Deno.writeTextFile(
      `${tempDir}/src/main.rs`,
      await Deno.readTextFile(new URL("./rust_probe.rs", import.meta.url)),
    );

    const child = new Deno.Command("cargo", {
      args: [
        "run",
        "--offline",
        "--quiet",
        "--manifest-path",
        `${tempDir}/Cargo.toml`,
      ],
      cwd: tempDir,
      env: { CARGO_HOME: cargoHome },
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    const stderrPromise = new Response(child.stderr).text();
    const reader = child.stdout.getReader();
    let firstLine: string;
    try {
      firstLine = await readLine(reader);
    } catch {
      const [status, stderr] = await Promise.all([child.status, stderrPromise]);
      throw new Error(
        `Rust SSH probe exited before providing a public key (status ${status.code}): ${stderr}`,
      );
    }
    if (!firstLine.startsWith("ssh-ed25519 ")) {
      throw new Error(
        "Rust probe did not provide an SSH public recipient line.",
      );
    }

    const recipient = await SshRecipient.parse(firstLine);
    const plaintext = new Uint8Array([0, 1, 127, 128, 255, 0]);
    const encrypter = new Encrypter();
    encrypter.addRecipient(recipient);
    const ciphertext = await encrypter.encrypt(plaintext);
    const stdin = child.stdin.getWriter();
    await stdin.write(encoder.encode(`${base64(ciphertext)}\n`));
    await stdin.close();

    const restoredHex = await readLine(reader);
    const status = await child.status;
    const stderr = await stderrPromise;
    if (!status.success) {
      throw new Error(`Pinned Rust age probe failed: ${stderr}`);
    }
    if (restoredHex !== hex(plaintext)) {
      throw new Error(
        "Pinned Rust implementation restored different plaintext.",
      );
    }
  } finally {
    await Deno.remove(tempDir, { recursive: true });
  }
});

function cargoManifest(rsAgeDir: string): string {
  const path = rsAgeDir.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
  return `[package]\nname = "age-ssh-interop-probe"\nversion = "0.0.0"\nedition = "2024"\n\n[dependencies]\nneotales-age = { path = "${path}" }\nbase64 = "0.23"\ngetrandom = { version = "0.4", features = ["sys_rng"] }\nzeroize = "1.9.2"\n`;
}

async function readLine(
  reader: ReadableStreamDefaultReader<Uint8Array>,
): Promise<string> {
  let output = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) {
      throw new Error("Rust probe exited before completing the exchange.");
    }
    output += decoder.decode(value, { stream: true });
    const newline = output.indexOf("\n");
    if (newline >= 0) return output.slice(0, newline).replace(/\r$/, "");
  }
}

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}
