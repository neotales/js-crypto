use std::io::{self, BufRead, Write};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use neotales_age::{AgeIdentity, SshEd25519Key, decrypt_with_identities};
use zeroize::{Zeroize, Zeroizing};

fn write_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

fn open_ssh_key(seed: &[u8; 32], public_blob: &[u8]) -> AgeIdentity {
    let mut private = Zeroizing::new(Vec::new());
    let mut check = [0; 4];
    getrandom::fill(&mut check).expect("OS randomness for ephemeral interop key");
    private.extend_from_slice(&check);
    private.extend_from_slice(&check);
    write_string(&mut private, b"ssh-ed25519");
    let kind_length = u32::from_be_bytes(public_blob[..4].try_into().unwrap()) as usize;
    let public_length_offset = 4 + kind_length;
    let public_length = u32::from_be_bytes(
        public_blob[public_length_offset..public_length_offset + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let public_offset = public_length_offset + 4;
    let public = &public_blob[public_offset..public_offset + public_length];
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
    // AgeIdentity parses the in-memory PEM; neither the identity nor its
    // generated private encoding is written to a file or emitted on stdout.
    let identity = AgeIdentity::from_ssh_private_key_bytes(&pem_bytes)
        .expect("construct ephemeral SSH identity");
    pem.zeroize();
    encoded.zeroize();
    pem_bytes.zeroize();
    key.zeroize();
    private.zeroize();
    identity
}

fn main() {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).expect("OS randomness for ephemeral SSH seed");
    let line = SshEd25519Key::export_public_key(&seed).expect("export synthetic public key");
    let encoded = line.split_whitespace().nth(1).expect("public key encoding");
    let public_blob = STANDARD.decode(encoded).expect("public key base64");
    let identity = open_ssh_key(&seed, &public_blob);
    seed.zeroize();
    println!("{line}");
    io::stdout()
        .flush()
        .expect("flush ephemeral public recipient");

    let mut encoded_ciphertext = String::new();
    io::stdin()
        .lock()
        .read_line(&mut encoded_ciphertext)
        .expect("read ciphertext sent over stdin");
    let ciphertext = STANDARD
        .decode(encoded_ciphertext.trim())
        .expect("ciphertext base64");
    let plaintext = decrypt_with_identities(&ciphertext, &[Box::new(identity)])
        .expect("Rust age implementation decrypts JS ciphertext");
    println!(
        "{}",
        plaintext
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
}
