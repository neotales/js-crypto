use std::io::{self, Read};

use neotales_keepass::{KdbxFile, KdbxReadLimits};

const MAX_KDBX_BYTES: usize = 1024 * 1024;
const MARKER: &str = "harmless-kdbx-marker-a84d";
const ATTACHMENT: &[u8] = &[0x11, 0x80, 0x22, 0x00, 0x33];
const PROFILES: [(&str, [u8; 16], [u8; 16]); 6] = [
    ("AES-CBC/AES-KDF", aes_uuid(), aes_kdf_uuid()),
    ("AES-CBC/Argon2d", aes_uuid(), argon2d_uuid()),
    ("AES-CBC/Argon2id", aes_uuid(), argon2id_uuid()),
    ("ChaCha20/AES-KDF", chacha_uuid(), aes_kdf_uuid()),
    ("ChaCha20/Argon2d", chacha_uuid(), argon2d_uuid()),
    ("ChaCha20/Argon2id", chacha_uuid(), argon2id_uuid()),
];

const fn aes_uuid() -> [u8; 16] {
    [
        0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A,
        0xFF,
    ]
}

const fn chacha_uuid() -> [u8; 16] {
    [
        0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5,
        0x9A,
    ]
}

const fn aes_kdf_uuid() -> [u8; 16] {
    [
        0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F,
        0xEA,
    ]
}

const fn argon2d_uuid() -> [u8; 16] {
    [
        0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A,
        0x0C,
    ]
}

const fn argon2id_uuid() -> [u8; 16] {
    [
        0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1,
        0xE6,
    ]
}

fn read_exact_or_eof(input: &mut impl Read, bytes: &mut [u8]) -> io::Result<bool> {
    let mut read = 0;
    while read < bytes.len() {
        match input.read(&mut bytes[read..])? {
            0 if read == 0 => return Ok(false),
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated fixed protocol",
                ));
            }
            count => read += count,
        }
    }
    Ok(true)
}

fn consume_and_assert(bytes: &[u8], profile: (&str, [u8; 16], [u8; 16])) -> io::Result<()> {
    let (name, cipher_uuid, kdf_uuid) = profile;
    if bytes.len() < 12 {
        return Err(io::Error::other("fixture header truncated"));
    }
    if !bytes.windows(16).any(|window| window == cipher_uuid)
        || !bytes.windows(16).any(|window| window == kdf_uuid)
    {
        return Err(io::Error::other("outer cipher or KDF UUID differs"));
    }
    let database = KdbxFile::load_password(bytes, MARKER, &KdbxReadLimits::default())
        .map_err(|_| io::Error::other("KDBX rejected"))?;
    let entry = database
        .root
        .groups
        .iter()
        .find(|group| group.name == "synthetic-nested-group")
        .and_then(|group| group.entries.first())
        .ok_or_else(|| io::Error::other("entry missing"))?;
    if database.meta.name != "synthetic-kdbx-interop" {
        return Err(io::Error::other("database name differs"));
    }
    if database.meta.history_max_items != Some(-1) {
        return Err(io::Error::other("history maximum differs"));
    }
    if entry.title != "synthetic-entry" {
        return Err(io::Error::other("entry title differs"));
    }
    if entry.username != "synthetic-user" {
        return Err(io::Error::other("entry username differs"));
    }
    if entry.url != "https://synthetic.invalid/marker" {
        return Err(io::Error::other("entry URL differs"));
    }
    if !entry
        .password
        .with_revealed_text(|value| value == MARKER)
        .map_err(|_| io::Error::other("password marker unavailable"))?
    {
        return Err(io::Error::other("password marker differs"));
    }
    if entry.attachments.len() != 1 {
        return Err(io::Error::other("attachment count differs"));
    }
    let field = entry
        .field("fixture-marker")
        .ok_or_else(|| io::Error::other("custom field missing"))?;
    if !field
        .value
        .with_revealed_text(|value| value == "field-marker-51c2")
        .map_err(|_| io::Error::other("field marker unavailable"))?
    {
        return Err(io::Error::other("custom field marker differs"));
    }
    let binary = database
        .binary_pool
        .get(entry.attachments[0].reference)
        .ok_or_else(|| io::Error::other("attachment missing"))?;
    if binary.data.as_slice() != ATTACHMENT {
        return Err(io::Error::other("attachment bytes differ"));
    }
    if u32::from_le_bytes(bytes[8..12].try_into().unwrap()) != 0x0004_0001 {
        return Err(io::Error::other("writer did not emit KDBX 4.1"));
    }
    println!("Rust accepted {name} synthetic markers.");
    Ok(())
}

fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut seen = 0usize;
    let mut failures = 0usize;
    loop {
        let mut ordinal = [0u8; 1];
        if !read_exact_or_eof(&mut input, &mut ordinal)? {
            break;
        }
        let index = usize::from(ordinal[0]);
        let profile = PROFILES
            .get(index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown fixture profile"))?;
        let profile_name = profile.0;
        if index != seen {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture profile order differs",
            ));
        }
        let mut prefix = [0u8; 4];
        input.read_exact(&mut prefix)?;
        let length = u32::from_le_bytes(prefix) as usize;
        if length == 0 || length > MAX_KDBX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture frame out of bounds",
            ));
        }
        let mut bytes = vec![0; length];
        input.read_exact(&mut bytes)?;
        match consume_and_assert(&bytes, *profile) {
            Ok(()) => {}
            Err(error) => {
                eprintln!("Profile {index} ({profile_name}) failed: {error}");
                failures += 1;
            }
        }
        seen += 1;
    }
    if seen != PROFILES.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "fixture profile matrix incomplete",
        ));
    }
    if failures > 0 {
        return Err(io::Error::other(format!(
            "{failures} profile(s) failed Rust verification"
        )));
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Synthetic Rust KDBX consumer failed: {error}");
        std::process::exit(1);
    }
}
