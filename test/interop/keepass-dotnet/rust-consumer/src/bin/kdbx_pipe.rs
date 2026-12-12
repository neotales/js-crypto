use std::io::{self, Read, Write};

use neotales_keepass::{
    Attachment, Entry, Field, Group, Kdbx3WriteOptions, KdbxCompression, KdbxCredentials, KdbxFile,
    KdbxKdf, KdbxOuterCipher, KdbxReadLimits, KdbxWriteOptions, KeePassDatabase, ProtectedValue,
};

const MAX_KDBX_BYTES: usize = 1024 * 1024;
const MARKER: &str = "harmless-kdbx-marker-a84d";
const PASSPHRASE: &str = MARKER;
const ATTACHMENT: &[u8] = &[0x11, 0x80, 0x22, 0x00, 0x33];
const DOTNET_INTEROP_ARGON2_MEMORY_KIB: u32 = 1024;
const CASES: [(KdbxOuterCipher, KdbxKdf); 6] = [
    (KdbxOuterCipher::Aes, KdbxKdf::Aes),
    (KdbxOuterCipher::Aes, KdbxKdf::Argon2d),
    (KdbxOuterCipher::Aes, KdbxKdf::Argon2id),
    (KdbxOuterCipher::ChaCha20, KdbxKdf::Aes),
    (KdbxOuterCipher::ChaCha20, KdbxKdf::Argon2d),
    (KdbxOuterCipher::ChaCha20, KdbxKdf::Argon2id),
];

fn fixture() -> KeePassDatabase {
    let mut database = KeePassDatabase::default();
    database.meta.name = "synthetic-kdbx-interop".into();
    database.meta.history_max_items = Some(-1);
    let group = database
        .root
        .add_group(Group::new("synthetic-nested-group"));
    let binary_reference = database.binary_pool.add(ATTACHMENT.to_vec(), false);
    let mut entry = Entry::new("synthetic-entry");
    entry.username = "synthetic-user".into();
    entry.password = ProtectedValue::from_text(MARKER);
    entry.url = "https://synthetic.invalid/marker".into();
    entry.notes = "Synthetic-only integration fixture.".into();
    entry
        .fields
        .push(Field::new("fixture-marker", "field-marker-51c2"));
    entry.attachments.push(Attachment {
        name: "dummy-marker.bin".into(),
        reference: binary_reference,
    });
    group.add_entry(entry);
    database
}

fn produce_kdbx4(cipher: KdbxOuterCipher, kdf: KdbxKdf) -> io::Result<Vec<u8>> {
    produce_kdbx4_with_memory(cipher, kdf, 32)
}

fn produce_kdbx4_with_memory(
    cipher: KdbxOuterCipher,
    kdf: KdbxKdf,
    argon2_memory_kib: u32,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    KdbxFile::save(
        &fixture(),
        &mut bytes,
        &mut KdbxCredentials::password(PASSPHRASE)
            .map_err(|_| io::Error::other("synthetic fixture creation failed"))?,
        KdbxWriteOptions {
            cipher,
            kdf,
            aes_kdf_rounds: 8,
            argon2_memory_kib,
            argon2_time: 1,
            argon2_lanes: 1,
            compression: KdbxCompression::None,
            ..KdbxWriteOptions::default()
        },
        &KdbxReadLimits::default(),
    )
    .map_err(|_| io::Error::other("synthetic KDBX4 production failed"))?;
    Ok(bytes)
}

fn produce_kdbx3() -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    KdbxFile::save_kdbx3(
        &fixture(),
        &mut bytes,
        &mut KdbxCredentials::password(PASSPHRASE)
            .map_err(|_| io::Error::other("synthetic fixture creation failed"))?,
        Kdbx3WriteOptions {
            compression: KdbxCompression::None,
            aes_kdf_rounds: 8,
            block_bytes: 1024,
        },
        &KdbxReadLimits::default(),
    )
    .map_err(|_| io::Error::other("synthetic KDBX3 production failed"))?;
    Ok(bytes)
}

fn consume_and_assert(bytes: &[u8]) -> io::Result<()> {
    let database = KdbxFile::load_password(bytes, PASSPHRASE, &KdbxReadLimits::default())
        .map_err(|_| io::Error::other("returned synthetic KDBX was rejected"))?;
    let entry = database
        .root
        .groups
        .iter()
        .find(|group| group.name == "synthetic-nested-group")
        .and_then(|group| group.entries.first())
        .ok_or_else(|| io::Error::other("synthetic entry missing"))?;
    if database.meta.name != "synthetic-kdbx-interop"
        || database.meta.history_max_items != Some(-1)
        || entry.title != "synthetic-entry"
        || entry.username != "synthetic-user"
        || entry.url != "https://synthetic.invalid/marker"
        || !entry
            .password
            .with_revealed_text(|text| text == MARKER)
            .map_err(|_| io::Error::other("synthetic marker verification failed"))?
        || entry.attachments.len() != 1
    {
        return Err(io::Error::other("returned synthetic KDBX semantics differ"));
    }
    let field = entry
        .field("fixture-marker")
        .ok_or_else(|| io::Error::other("synthetic field missing"))?;
    if field
        .value
        .with_revealed_text(|text| text == "field-marker-51c2")
        .map_err(|_| io::Error::other("synthetic field verification failed"))?
        == false
    {
        return Err(io::Error::other("returned synthetic field differs"));
    }
    let binary = database
        .binary_pool
        .get(entry.attachments[0].reference)
        .ok_or_else(|| io::Error::other("synthetic attachment missing"))?;
    if binary.data.as_slice() != ATTACHMENT {
        return Err(io::Error::other("returned synthetic attachment differs"));
    }
    Ok(())
}

fn write_frame(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_KDBX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "synthetic frame exceeds its fixed bound",
        ));
    }
    output.write_all(&(bytes.len() as u32).to_le_bytes())?;
    output.write_all(bytes)?;
    output.flush()
}

fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    input.read_exact(&mut prefix)?;
    let length = u32::from_le_bytes(prefix) as usize;
    if length == 0 || length > MAX_KDBX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "returned KDBX exceeds its fixed bound",
        ));
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn run_pipe() -> io::Result<()> {
    run_pipe_with_argon2_memory(32)
}

fn run_dotnet_interop_pipe() -> io::Result<()> {
    run_pipe_with_argon2_memory(DOTNET_INTEROP_ARGON2_MEMORY_KIB)
}

fn run_pipe_with_argon2_memory(argon2_memory_kib: u32) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let mut stdin = io::stdin().lock();
    for (case_id, (cipher, kdf)) in CASES.into_iter().enumerate() {
        stdout.write_all(&[case_id as u8])?;
        let bytes = produce_kdbx4_with_memory(cipher, kdf, argon2_memory_kib)?;
        write_frame(&mut stdout, &bytes)?;
        consume_and_assert(&bytes)?;
        let returned = read_frame(&mut stdin)?;
        consume_and_assert(&returned)?;
    }

    stdout.write_all(&[6u8])?;
    let bytes = produce_kdbx3()?;
    write_frame(&mut stdout, &bytes)?;
    consume_and_assert(&bytes)?;
    let returned = read_frame(&mut stdin)?;
    consume_and_assert(&returned)?;
    stdout.write_all(&[0xff])?;
    stdout.flush()
}

fn self_test() -> io::Result<()> {
    for (cipher, kdf) in CASES {
        let bytes = produce_kdbx4(cipher, kdf)?;
        consume_and_assert(&bytes)?;
    }
    let bytes = produce_kdbx3()?;
    consume_and_assert(&bytes)
}

fn main() {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match arguments.as_slice() {
        [] => run_pipe(),
        [argument] if argument == "--dotnet-interop" => run_dotnet_interop_pipe(),
        [argument] if argument == "--self-test" => self_test(),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported fixed bridge mode",
        )),
    };
    if result.is_err() {
        // Deliberately omit parser errors and all fixture contents.
        let _ = writeln!(io::stderr(), "synthetic KDBX peer failed");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_producer_consumer_matrix_accepts_all_synthetic_variants() {
        self_test().expect("synthetic Rust producer/consumer matrix");
    }
}
