use std::io::{self, BufRead, Write};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use neotales_age::{AgeIdentity, SshEd25519Key, SshRsaKey, decrypt_with_identities};
use rsa::PrivateKey;
use zeroize::{Zeroize, Zeroizing};

fn write_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

fn make_ed25519_identity(seed: &[u8; 32], public_blob: &[u8]) -> AgeIdentity {
    let kind_length = u32::from_be_bytes(public_blob[..4].try_into().unwrap()) as usize;
    let public_length_offset = 4 + kind_length;
    let public_length = u32::from_be_bytes(
        public_blob[public_length_offset..public_length_offset + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let public_offset = public_length_offset + 4;
    let public = &public_blob[public_offset..public_offset + public_length];

    let mut private = Zeroizing::new(Vec::new());
    let mut check = [0; 4];
    getrandom::fill(&mut check).expect("OS randomness for ephemeral SSH check value");
    private.extend_from_slice(&check);
    private.extend_from_slice(&check);
    write_string(&mut private, b"ssh-ed25519");
    write_string(&mut private, public);
    let mut expanded_private = Zeroizing::new(Vec::with_capacity(64));
    expanded_private.extend_from_slice(seed);
    expanded_private.extend_from_slice(public);
    write_string(&mut private, &expanded_private);
    write_string(&mut private, b"age-ssh-interop");
    for index in 1u8.. {
        if private.len() % 8 == 0 {
            break;
        }
        private.push(index);
    }

    let mut key = Zeroizing::new(b"openssh-key-v1\0".to_vec());
    write_string(&mut key, b"none");
    write_string(&mut key, b"none");
    write_string(&mut key, b"");
    key.extend_from_slice(&1u32.to_be_bytes());
    write_string(&mut key, public_blob);
    write_string(&mut key, &private);

    let mut encoded = Zeroizing::new(STANDARD.encode(&key));
    let mut pem = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for line in encoded.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    let mut pem_bytes = Zeroizing::new(pem.as_bytes().to_vec());
    let identity = AgeIdentity::from_ssh_private_key_bytes(&pem_bytes)
        .expect("construct ephemeral SSH Ed25519 identity");
    pem.zeroize();
    encoded.zeroize();
    pem_bytes.zeroize();
    key.zeroize();
    private.zeroize();
    identity
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let kind = std::env::args().nth(1).ok_or("expected ed25519 or rsa")?;
    let (recipient, identity) = match kind.as_str() {
        "ed25519" => {
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::fill(seed.as_mut()).expect("OS randomness for ephemeral SSH seed");
            let recipient = SshEd25519Key::export_public_key(&seed)?;
            let encoded = recipient
                .split_whitespace()
                .nth(1)
                .ok_or("public encoding")?;
            let public_blob = STANDARD.decode(encoded)?;
            let identity = make_ed25519_identity(&seed, &public_blob);
            seed.zeroize();
            (recipient, identity)
        }
        "rsa" => {
            let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
            let private = rsa::RsaPrivateKey::new(&mut rng, 2048)?;
            let recipient = SshRsaKey::export_public_key(&private.to_public_key())?;
            let identity = AgeIdentity::from_ssh_rsa_private_key(&private)?;
            (recipient, identity)
        }
        _ => return Err("expected ed25519 or rsa".into()),
    };

    // The identity is retained only in this process; the boundary receives its
    // public line and later receives the JS ciphertext through stdin.
    println!("{recipient}");
    io::stdout().flush()?;
    let mut encoded_ciphertext = String::new();
    io::stdin().lock().read_line(&mut encoded_ciphertext)?;
    let ciphertext = STANDARD.decode(encoded_ciphertext.trim())?;
    let plaintext = decrypt_with_identities(&ciphertext, &[Box::new(identity)])?;
    println!(
        "{}",
        plaintext
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
