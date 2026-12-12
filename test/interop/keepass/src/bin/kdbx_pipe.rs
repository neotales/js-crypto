use std::io::{self, Read, Write};

use neotales_keepass::{
    Attachment, Entry, Field, Group, Kdbx3WriteOptions, KdbxCompression, KdbxCredentials, KdbxFile,
    KdbxKdf, KdbxOuterCipher, KdbxReadLimits, KdbxWriteOptions, KeePassDatabase, ProtectedValue,
};

const MAX_KDBX_BYTES: usize = 1024 * 1024;
const MARKER: &str = "harmless-kdbx-marker-a84d";
const PASSPHRASE: &str = MARKER;
const EDITED_TITLE: &str = "edited-synthetic-entry";
const ATTACHMENT: &[u8] = &[0x11, 0x80, 0x22, 0x00, 0x33];
const CASES: [(KdbxOuterCipher, KdbxKdf); 6] = [
    (KdbxOuterCipher::Aes, KdbxKdf::Aes),
    (KdbxOuterCipher::Aes, KdbxKdf::Argon2d),
    (KdbxOuterCipher::Aes, KdbxKdf::Argon2id),
    (KdbxOuterCipher::ChaCha20, KdbxKdf::Aes),
    (KdbxOuterCipher::ChaCha20, KdbxKdf::Argon2d),
    (KdbxOuterCipher::ChaCha20, KdbxKdf::Argon2id),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Version {
    Kdbx31,
    Kdbx41,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Profile {
    version: Version,
    cipher: KdbxOuterCipher,
    kdf: KdbxKdf,
}

fn fixture(title: &str) -> KeePassDatabase {
    let mut database = KeePassDatabase::default();
    database.meta.name = "synthetic-kdbx-interop".into();
    database.meta.history_max_items = Some(-1);
    let group = database
        .root
        .add_group(Group::new("synthetic-nested-group"));
    let binary_reference = database.binary_pool.add(ATTACHMENT.to_vec(), false);
    let mut entry = Entry::new(title);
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
    save_kdbx4(&fixture("synthetic-entry"), cipher, kdf)
}

fn save_kdbx4(
    database: &KeePassDatabase,
    cipher: KdbxOuterCipher,
    kdf: KdbxKdf,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    KdbxFile::save(
        database,
        &mut bytes,
        &mut KdbxCredentials::password(PASSPHRASE)
            .map_err(|_| io::Error::other("synthetic fixture creation failed"))?,
        KdbxWriteOptions {
            cipher,
            kdf,
            aes_kdf_rounds: 8,
            argon2_memory_kib: 32,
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
    save_kdbx3(&fixture("synthetic-entry"))
}

fn save_kdbx3(database: &KeePassDatabase) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    KdbxFile::save_kdbx3(
        database,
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
    assert_semantics(bytes, "synthetic-entry")
}

fn assert_semantics(bytes: &[u8], expected_title: &str) -> io::Result<()> {
    let database = KdbxFile::load_password(bytes, PASSPHRASE, &KdbxReadLimits::default())
        .map_err(|_| io::Error::other("returned synthetic KDBX was rejected"))?;
    let entry = database
        .root
        .groups
        .iter()
        .find(|group| group.name == "synthetic-nested-group")
        .and_then(|group| group.entries.first())
        .ok_or_else(|| io::Error::other("synthetic entry missing"))?;
    if database.root.groups.len() != 1
        || database.root.groups[0].entries.len() != 1
        || database.meta.name != "synthetic-kdbx-interop"
        || database.meta.history_max_items != Some(-1)
        || entry.title != expected_title
        || entry.username != "synthetic-user"
        || entry.url != "https://synthetic.invalid/marker"
        || entry.notes != "Synthetic-only integration fixture."
        || !entry
            .password
            .with_revealed_text(|text| text == MARKER)
            .map_err(|_| io::Error::other("synthetic marker verification failed"))?
        || entry.attachments.len() != 1
        || entry.attachments[0].name != "dummy-marker.bin"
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

fn expected_profile(case_id: u8) -> Option<Profile> {
    match case_id {
        0..=5 => {
            let (cipher, kdf) = CASES[usize::from(case_id)];
            Some(Profile {
                version: Version::Kdbx41,
                cipher,
                kdf,
            })
        }
        6 => Some(Profile {
            version: Version::Kdbx31,
            cipher: KdbxOuterCipher::Aes,
            kdf: KdbxKdf::Aes,
        }),
        _ => None,
    }
}

fn parse_profile(bytes: &[u8]) -> io::Result<Profile> {
    if bytes.len() < 12
        || u32::from_le_bytes(bytes[0..4].try_into().unwrap()) != 0x9aa2_d903
        || u32::from_le_bytes(bytes[4..8].try_into().unwrap()) != 0xb54b_fb67
    {
        return Err(io::Error::other("invalid synthetic KDBX header"));
    }
    let version_word = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let version = match version_word {
        0x0003_0001 => Version::Kdbx31,
        0x0004_0001 => Version::Kdbx41,
        _ => return Err(io::Error::other("unexpected synthetic KDBX version")),
    };
    let mut offset = 12usize;
    let mut cipher = None;
    let mut kdf = None;
    let mut kdbx3_rounds = false;
    let mut ended = false;
    while offset < bytes.len() {
        let id = *bytes
            .get(offset)
            .ok_or_else(|| io::Error::other("truncated synthetic header"))?;
        offset += 1;
        let size = match version {
            Version::Kdbx31 => {
                let raw = take(bytes, &mut offset, 2)?;
                usize::from(u16::from_le_bytes(raw.try_into().unwrap()))
            }
            Version::Kdbx41 => {
                let raw = take(bytes, &mut offset, 4)?;
                usize::try_from(u32::from_le_bytes(raw.try_into().unwrap()))
                    .map_err(|_| io::Error::other("oversized synthetic header field"))?
            }
        };
        let value = take(bytes, &mut offset, size)?;
        if id == 0 {
            let valid_terminator = match version {
                Version::Kdbx31 => value.is_empty(),
                Version::Kdbx41 => value == [13, 10, 13, 10],
            };
            if !valid_terminator {
                return Err(io::Error::other("invalid synthetic header terminator"));
            }
            ended = true;
            break;
        }
        match id {
            2 => {
                cipher = Some(match value {
                    [
                        0x31,
                        0xc1,
                        0xf2,
                        0xe6,
                        0xbf,
                        0x71,
                        0x43,
                        0x50,
                        0xbe,
                        0x58,
                        0x05,
                        0x21,
                        0x6a,
                        0xfc,
                        0x5a,
                        0xff,
                    ] => KdbxOuterCipher::Aes,
                    [
                        0xd6,
                        0x03,
                        0x8a,
                        0x2b,
                        0x8b,
                        0x6f,
                        0x4c,
                        0xb5,
                        0xa5,
                        0x24,
                        0x33,
                        0x9a,
                        0x31,
                        0xdb,
                        0xb5,
                        0x9a,
                    ] => KdbxOuterCipher::ChaCha20,
                    _ => return Err(io::Error::other("unexpected synthetic KDBX cipher")),
                });
            }
            6 if version == Version::Kdbx31 && value.len() == 8 => kdbx3_rounds = true,
            11 if version == Version::Kdbx41 => kdf = Some(parse_kdf(value)?),
            _ => {}
        }
    }
    if !ended {
        return Err(io::Error::other("unterminated synthetic KDBX header"));
    }
    let cipher = cipher.ok_or_else(|| io::Error::other("missing synthetic cipher"))?;
    let kdf = match version {
        Version::Kdbx31 if kdbx3_rounds && cipher == KdbxOuterCipher::Aes => KdbxKdf::Aes,
        Version::Kdbx31 => return Err(io::Error::other("invalid KDBX3 profile")),
        Version::Kdbx41 => kdf.ok_or_else(|| io::Error::other("missing synthetic KDF"))?,
    };
    Ok(Profile {
        version,
        cipher,
        kdf,
    })
}

fn parse_kdf(bytes: &[u8]) -> io::Result<KdbxKdf> {
    if bytes.len() < 3 || bytes[0..2] != [0, 1] {
        return Err(io::Error::other("invalid synthetic KDF dictionary"));
    }
    let mut offset = 2usize;
    let mut uuid = None;
    let mut ended = false;
    while offset < bytes.len() {
        let kind = bytes[offset];
        offset += 1;
        if kind == 0 {
            ended = true;
            break;
        }
        let key = take_value(bytes, &mut offset)?;
        let value = take_value(bytes, &mut offset)?;
        if key == b"$UUID" {
            if kind != 0x42 {
                return Err(io::Error::other("invalid synthetic KDF identifier"));
            }
            uuid = Some(value);
        }
    }
    if !ended || offset != bytes.len() {
        return Err(io::Error::other("invalid synthetic KDF terminator"));
    }
    match uuid {
        Some(
            [
                0xc9,
                0xd9,
                0xf3,
                0x9a,
                0x62,
                0x8a,
                0x44,
                0x60,
                0xbf,
                0x74,
                0x0d,
                0x08,
                0xc1,
                0x8a,
                0x4f,
                0xea,
            ],
        ) => Ok(KdbxKdf::Aes),
        Some(
            [
                0xef,
                0x63,
                0x6d,
                0xdf,
                0x8c,
                0x29,
                0x44,
                0x4b,
                0x91,
                0xf7,
                0xa9,
                0xa4,
                0x03,
                0xe3,
                0x0a,
                0x0c,
            ],
        ) => Ok(KdbxKdf::Argon2d),
        Some(
            [
                0x9e,
                0x29,
                0x8b,
                0x19,
                0x56,
                0xdb,
                0x47,
                0x73,
                0xb2,
                0x3d,
                0xfc,
                0x3e,
                0xc6,
                0xf0,
                0xa1,
                0xe6,
            ],
        ) => Ok(KdbxKdf::Argon2id),
        _ => Err(io::Error::other("unexpected synthetic KDF profile")),
    }
}

fn take<'a>(bytes: &'a [u8], offset: &mut usize, length: usize) -> io::Result<&'a [u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| io::Error::other("synthetic header length overflow"))?;
    let value = bytes
        .get(*offset..end)
        .ok_or_else(|| io::Error::other("truncated synthetic header field"))?;
    *offset = end;
    Ok(value)
}

fn take_value<'a>(bytes: &'a [u8], offset: &mut usize) -> io::Result<&'a [u8]> {
    let length = take(bytes, offset, 4)?;
    let length = usize::try_from(u32::from_le_bytes(length.try_into().unwrap()))
        .map_err(|_| io::Error::other("oversized synthetic dictionary value"))?;
    take(bytes, offset, length)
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
    let mut stdout = io::stdout().lock();
    let mut stdin = io::stdin().lock();
    for (case_id, (cipher, kdf)) in CASES.into_iter().enumerate() {
        stdout.write_all(&[case_id as u8])?;
        let bytes = produce_kdbx4(cipher, kdf)?;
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

fn produce(profile: Profile) -> io::Result<Vec<u8>> {
    match profile.version {
        Version::Kdbx31 => produce_kdbx3(),
        Version::Kdbx41 => produce_kdbx4(profile.cipher, profile.kdf),
    }
}

fn save_profile(database: &KeePassDatabase, profile: Profile) -> io::Result<Vec<u8>> {
    match profile.version {
        Version::Kdbx31 => save_kdbx3(database),
        Version::Kdbx41 => save_kdbx4(database, profile.cipher, profile.kdf),
    }
}

fn run_edit_pipe(case_ids: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let mut stdin = io::stdin().lock();
    for &case_id in case_ids {
        let profile = expected_profile(case_id)
            .ok_or_else(|| io::Error::other("unsupported fixed edit case"))?;
        stdout.write_all(&[case_id])?;
        let original = produce(profile)?;
        if parse_profile(&original)? != profile {
            return Err(io::Error::other("synthetic producer profile mismatch"));
        }
        assert_semantics(&original, "synthetic-entry")?;
        write_frame(&mut stdout, &original)?;

        let returned = read_frame(&mut stdin)?;
        if returned == original
            || parse_profile(&returned)? != profile
            || assert_semantics(&returned, EDITED_TITLE).is_err()
        {
            return Err(io::Error::other("returned KDBX failed fixed edit checks"));
        }
    }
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

fn edited_fixture(title: &str, drop_attachment: bool) -> KeePassDatabase {
    let mut database = fixture(title);
    if drop_attachment {
        database.root.groups[0].entries[0].attachments.clear();
    }
    database
}

fn verify_edit(bytes: &[u8], expected_profile: Profile) -> bool {
    parse_profile(bytes).is_ok_and(|profile| profile == expected_profile)
        && assert_semantics(bytes, EDITED_TITLE).is_ok()
}

fn self_test_edit_guards() -> io::Result<()> {
    for case_id in 0..=6 {
        let profile = expected_profile(case_id).expect("fixed test case");
        let original = produce(profile)?;
        if parse_profile(&original)? != profile {
            return Err(io::Error::other("synthetic producer profile mismatch"));
        }

        let valid = save_profile(&edited_fixture(EDITED_TITLE, false), profile)?;
        if valid == original || !verify_edit(&valid, profile) {
            return Err(io::Error::other("valid synthetic edit was rejected"));
        }

        // Echo is rejected: the fixed title was not changed.
        if verify_edit(&original, profile) {
            return Err(io::Error::other("echo guard failed"));
        }

        // A changed title cannot compensate for losing the fixed attachment.
        let dropped = save_profile(&edited_fixture(EDITED_TITLE, true), profile)?;
        if verify_edit(&dropped, profile) {
            return Err(io::Error::other("attachment guard failed"));
        }

        // The same model written under a different supported profile is rejected.
        let wrong_profile = match profile.version {
            Version::Kdbx31 => Profile {
                version: Version::Kdbx41,
                cipher: KdbxOuterCipher::Aes,
                kdf: KdbxKdf::Aes,
            },
            Version::Kdbx41 => Profile {
                cipher: if profile.cipher == KdbxOuterCipher::Aes {
                    KdbxOuterCipher::ChaCha20
                } else {
                    KdbxOuterCipher::Aes
                },
                ..profile
            },
        };
        let reprofiled = save_profile(&edited_fixture(EDITED_TITLE, false), wrong_profile)?;
        if verify_edit(&reprofiled, profile) {
            return Err(io::Error::other("profile guard failed"));
        }

        let wrong_title = save_profile(&edited_fixture("wrong-synthetic-entry", false), profile)?;
        if verify_edit(&wrong_title, profile) {
            return Err(io::Error::other("fixed-title guard failed"));
        }
    }
    Ok(())
}

fn main() {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match arguments.as_slice() {
        [] => run_pipe(),
        [argument] if argument == "--self-test" => self_test(),
        [argument] if argument == "--self-test-edits" => self_test_edit_guards(),
        [argument] if argument == "--edit-legacy" => run_edit_pipe(&[6]),
        [argument] if argument == "--edit-modern" => run_edit_pipe(&[0, 1, 2, 3, 4, 5]),
        [argument] if argument == "--edit-all" => run_edit_pipe(&[0, 1, 2, 3, 4, 5, 6]),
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

    #[test]
    fn edit_modes_have_strict_semantic_profile_and_ciphertext_guards() {
        self_test_edit_guards().expect("synthetic KDBX edit guard tests");
    }
}
