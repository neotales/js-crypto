import { encryptForSshRecipient } from "../../../jsr/age/mod.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const probeTimeoutMs = 300_000;

Deno.test("JS SSH recipients decrypt with pinned Rust for both algorithms", async () => {
  const targetDir = await Deno.makeTempDir({ prefix: "age-ssh-target-" });
  try {
    for (const kind of ["ed25519", "rsa"] as const) {
      await runInterop(kind, targetDir);
    }
  } finally {
    await Deno.remove(targetDir, { recursive: true });
  }
});

async function runInterop(
  kind: "ed25519" | "rsa",
  targetDir: string,
): Promise<void> {
  const child = new Deno.Command("cargo", {
    args: [
      "run",
      "--locked",
      "--quiet",
      "--manifest-path",
      new URL("./Cargo.toml", import.meta.url).pathname,
      "--",
      kind,
    ],
    env: { CARGO_TARGET_DIR: targetDir },
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  const stderrPromise = new Response(child.stderr).text();
  const statusPromise = child.status;
  let timedOut = false;
  let exited = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    try {
      child.kill("SIGKILL");
    } catch {
      // The probe may have exited at the timeout boundary.
    }
  }, probeTimeoutMs);
  const reader = child.stdout.getReader();
  try {
    const recipientLine = await readLine(reader);
    const expectedType = kind === "ed25519" ? "ssh-ed25519" : "ssh-rsa";
    if (!recipientLine.startsWith(`${expectedType} `)) {
      throw new Error(
        `Rust probe did not provide a ${expectedType} public line.`,
      );
    }

    const backing = new Uint8Array(16);
    const plaintext = backing.subarray(5, 11);
    plaintext.set([0, 1, 127, 128, 255, 0]);
    const expectedPlaintext = Uint8Array.from(plaintext);
    const encryption = encryptForSshRecipient(plaintext, recipientLine);
    plaintext.fill(0xa5);
    const ciphertext = await encryption;
    const stdin = child.stdin.getWriter();
    await stdin.write(encoder.encode(`${base64(ciphertext)}\n`));
    await stdin.close();

    const restoredHex = await readLine(reader);
    const [status, stderr] = await Promise.all([statusPromise, stderrPromise]);
    exited = true;
    if (timedOut) {
      throw new Error(`Rust ${kind} probe exceeded ${probeTimeoutMs} ms.`);
    }
    if (!status.success) {
      throw new Error(`Pinned Rust ${kind} age probe failed: ${stderr}`);
    }
    if (restoredHex !== hex(expectedPlaintext)) {
      throw new Error(
        `Pinned Rust ${kind} implementation restored different plaintext.`,
      );
    }
  } catch (error) {
    if (timedOut) {
      throw new Error(`Rust ${kind} probe exceeded ${probeTimeoutMs} ms.`);
    }
    throw error;
  } finally {
    clearTimeout(timeout);
    if (!exited) {
      try {
        child.kill("SIGKILL");
      } catch {
        // The probe may already have exited after reporting an error.
      }
      await Promise.allSettled([statusPromise, stderrPromise]);
    }
  }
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
