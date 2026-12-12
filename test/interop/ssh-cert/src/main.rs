use std::io::{self, Read};

use neotales_x509::ssh_cert::{CertificateType, verify_certificate};

const MAX_INPUT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 32;
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;

fn decode_hex(input: &str) -> Result<Vec<u8>, ()> {
    if input.len() % 2 != 0 {
        return Err(());
    }
    (0..input.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&input[index..index + 2], 16).map_err(|_| ()))
        .collect()
}

fn main() {
    let mut input = String::new();
    if io::stdin()
        .take(MAX_INPUT_BYTES + 1)
        .read_to_string(&mut input)
        .is_err()
        || input.len() as u64 > MAX_INPUT_BYTES
    {
        std::process::exit(2);
    }
    if input.lines().count() > MAX_RECORDS {
        std::process::exit(2);
    }
    for line in input.lines() {
        if line.len() > MAX_LINE_BYTES {
            println!("error");
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 5 {
            println!("error");
            continue;
        }
        let Ok(certificate) = decode_hex(fields[0]) else {
            println!("error");
            continue;
        };
        let Ok(ca_key) = decode_hex(fields[1]) else {
            println!("error");
            continue;
        };
        let Ok(principal_bytes) = decode_hex(fields[3]) else {
            println!("error");
            continue;
        };
        let Ok(principal) = std::str::from_utf8(&principal_bytes) else {
            println!("error");
            continue;
        };
        let Ok(now) = fields[4].parse::<u64>() else {
            println!("error");
            continue;
        };
        let expected_type = match fields[2] {
            "user" => CertificateType::User,
            "host" => CertificateType::Host,
            _ => {
                println!("error");
                continue;
            }
        };
        let accepted = verify_certificate(
            &certificate,
            expected_type,
            principal,
            now,
            &[],
            &ca_key,
        )
        .is_ok();
        println!("{}", if accepted { "accepted" } else { "rejected" });
    }
}
