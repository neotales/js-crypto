use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::Deserialize;
use std::io::{self, Read};

#[derive(Deserialize)]
struct Request {
    operation: String,
    key: String,
    nonce: String,
    #[serde(default)]
    aad: String,
    input: String,
}

fn main() {
    if let Err(error) = execute() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let mut request_text = String::new();
    io::stdin().read_to_string(&mut request_text)?;
    let request: Request = serde_json::from_str(&request_text)?;
    let key = hex::decode(request.key)?;
    let nonce = hex::decode(request.nonce)?;
    let aad = hex::decode(request.aad)?;
    let input = hex::decode(request.input)?;
    if key.len() != 32 || nonce.len() != 12 {
        return Err("invalid key or nonce length".into());
    }
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| io::Error::other("invalid key length"))?;
    let payload = Payload {
        msg: &input,
        aad: &aad,
    };
    let output = match request.operation.as_str() {
        "encrypt" => cipher
            .encrypt(Nonce::from_slice(&nonce), payload)
            .map_err(|_| io::Error::other("encryption failed"))?,
        "decrypt" => match cipher.decrypt(Nonce::from_slice(&nonce), payload) {
            Ok(output) => output,
            Err(_) => {
                println!(r#"{{"status":"auth-rejected"}}"#);
                return Ok(());
            }
        },
        _ => return Err("unknown operation".into()),
    };
    println!(
        r#"{{"status":"ok","output":"{}"}}"#,
        hex::encode(output)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_aead_vector_and_modified_tag() {
        let key = hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap();
        let nonce = hex::decode("070000004041424344454647").unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691",
        )
        .unwrap();
        let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
        let payload = Payload {
            msg: plaintext,
            aad: &aad,
        };
        let sealed = cipher.encrypt(Nonce::from_slice(&nonce), payload).unwrap();
        assert_eq!(sealed, expected);
        assert_eq!(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &expected,
                        aad: &aad,
                    },
                )
                .unwrap(),
            plaintext,
        );
        let mut modified = expected;
        *modified.last_mut().unwrap() ^= 1;
        assert!(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &modified,
                        aad: &aad,
                    },
                )
                .is_err()
        );
    }
}
