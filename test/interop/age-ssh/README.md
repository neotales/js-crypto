# SSH age interoperability check

This opt-in test verifies JavaScript-produced age ciphertext for both SSH
Ed25519 and RSA recipients with the pinned Rust `neotales-age` implementation.
The Rust probe generates a fresh identity in memory for each algorithm, returns
only its public SSH line, and keeps the private identity in process memory.
Ciphertext crosses stdin as base64; plaintext is compared through a hex result.
No key or ciphertext is written to disk, and the test never connects to a host.

The locked Cargo manifest pins rs-age at commit
`29bc07a2fb634d34f526fb79acf723669234f268`. Run:

```sh
deno test --config jsr/age/deno.json --allow-read --allow-write --allow-run=cargo \
  test/interop/age-ssh/interop.test.ts
```

Cargo runs with `--locked`; it may download the pinned public source and crates
when absent from the local Cargo cache. Its build target is a fresh temporary
directory removed after the test. No SSH, user files, external identities, or
credentials are used.
