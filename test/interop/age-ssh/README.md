# SSH age interoperability check

This opt-in test verifies JavaScript-produced age ciphertext with the pinned
Rust `neotales-age` implementation. The Rust probe generates a fresh Ed25519 key
in memory, returns only its public SSH line, and keeps its temporary identity in
process memory. Ciphertext crosses stdin as base64; plaintext is compared
through a hex result. No key or ciphertext is written to disk, and the test
never connects to a host.

Use an rs-age checkout at commit `29bc07a2fb634d34f526fb79acf723669234f268`,
with its dependency crates already cached for offline Cargo builds. Set
`RS_AGE_DIR` to the local `rs-age` crate directory and `CARGO_HOME` to the local
Cargo cache, then run:

```sh
RS_AGE_DIR="$RS_AGE_DIR" CARGO_HOME="$CARGO_HOME" \
  deno test --config jsr/age/deno.json \
  --allow-env=RS_AGE_DIR,CARGO_HOME --allow-read --allow-write \
  --allow-run=git,cargo test/interop/age-ssh/interop.test.ts
```

Cargo is invoked with `--offline`; missing cached dependencies fail rather than
falling back to a network fetch. VaelJS and the npm import parser are only
needed for the separate local package build check, not for this interop test.
