use base64::{engine::general_purpose::STANDARD, Engine};
use neotales_age::{AgeFile, AgeIdentity, AgeKey, AgeRecipient};
use serde_json::{json, Value};
use std::io::{self, Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let value: Value = serde_json::from_str(&input)?;
    let output = match value["op"].as_str().ok_or("missing op")? {
        "key" => {
            let key = if value["kind"] == "x25519" {
                #[allow(deprecated)]
                AgeKey::generate_x25519()?
            } else {
                AgeKey::generate_hybrid()?
            };
            json!({"identity": key.private_key, "recipient": key.public_key})
        }
        "encrypt" => {
            let recipient = AgeRecipient::from_public_key(value["recipient"].as_str().ok_or("recipient")?)?;
            let plaintext = STANDARD.decode(value["plaintext"].as_str().ok_or("plaintext")?)?;
            json!({"ciphertext": STANDARD.encode(AgeFile::encrypt(&plaintext, &[recipient])?)})
        }
        "decrypt" => {
            let identity = AgeIdentity::from_private_key(value["identity"].as_str().ok_or("identity")?)?;
            let ciphertext = STANDARD.decode(value["ciphertext"].as_str().ok_or("ciphertext")?)?;
            json!({"plaintext": STANDARD.encode(AgeFile::decrypt(&ciphertext, &[identity])?)})
        }
        "pass-encrypt" => {
            let recipient = AgeRecipient::from_passphrase(value["passphrase"].as_str().ok_or("passphrase")?, 18)?;
            let plaintext = STANDARD.decode(value["plaintext"].as_str().ok_or("plaintext")?)?;
            json!({"ciphertext": STANDARD.encode(AgeFile::encrypt(&plaintext, &[recipient])?)})
        }
        "pass-decrypt" => {
            let identity = AgeIdentity::from_passphrase(value["passphrase"].as_str().ok_or("passphrase")?)?;
            let ciphertext = STANDARD.decode(value["ciphertext"].as_str().ok_or("ciphertext")?)?;
            json!({"plaintext": STANDARD.encode(AgeFile::decrypt(&ciphertext, &[identity])?)})
        }
        _ => return Err("unknown operation".into()),
    };
    println!("{output}");
    Ok(())
}
