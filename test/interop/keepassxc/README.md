# KeePassXC interoperability

This opt-in native Node test exercises both directions independently using
disposable synthetic databases. Each case creates a private OS-temp directory,
isolates `HOME` and XDG config/data/cache directories for KeePassXC, supplies
the fixed test-only passphrase through stdin, and removes the scratch directory.
Only `synthetic-group-marker` and `synthetic-title-marker` are used as data. No
system store, network, external input path, real database, or real credential is
read.

The first case creates KDBX 4.1 with AES-256-CBC, gzip, AES-KDF at 1,000,000
rounds, and protected-value stream ID 2; KeePassXC opens it and lists both
markers. The second case uses KeePassXC CLI `db-create` to create its default
KDBX 3.1 database, then `mkdir` to create an empty synthetic group. JS uses the
public legacy read/write API with the explicit `allowLegacyKdbx3: true` opt-in
and carries forward KeePassXC's parsed save settings; KeePassXC then opens the
edited database and lists both markers. KeePassXC CLI 2.8.0 created the KDBX3.1
fixture with AES-KDF at 1,000,000 rounds. The test does not lower any KDF cost.

Run from a clean repository checkout after the pinned package install/build:

```sh
npm ci
npm run build
node --test test/interop/keepassxc/run.test.mjs
```

`keepassxc-cli` 2.8.0 was available and verified. The test uses
`db-create -q -p`, `mkdir -q`, and `ls -q -R`; other releases must pass the same
semantic assertions. Check the installed CLI with `keepassxc-cli --version`.
Each case runs separately, so failure in one direction does not suppress the
other.

The JS APIs accept already-derived composite key material, not a password. The
test derives that key from the fixed test-only passphrase and wipes transient
key buffers. It uses built public `npm/keepass/mod.js` and `npm/crypto/mod.js`
exports. No private source overlay or committed database fixture is used.
