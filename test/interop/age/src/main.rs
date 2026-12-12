use base64::{engine::general_purpose::STANDARD, Engine};
use neotales_age::{AgeError, AgeFile, AgeIdentity, AgeKey, AgeRecipient};
use serde_json::{json, Value};
use std::io::{self, Read};
use std::thread;
use std::time::Duration;

fn main() {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(1);
    }
    let Ok(request) = serde_json::from_str::<Value>(&input) else {
        std::process::exit(1);
    };
    if request["op"] == "test-control" {
        run_failure_control(request["mode"].as_str().unwrap_or(""));
    }
    let Ok(reply) = run(request) else {
        // An unexpected operation or error is a process failure, never a
        // structured decryption rejection.
        std::process::exit(1);
    };
    println!("{reply}");
}

fn run(request: Value) -> Result<Value, ()> {
    let output = match request["op"].as_str().ok_or(())? {
        "key" => {
            let key = if request["kind"] == "x25519" {
                #[allow(deprecated)]
                AgeKey::generate_x25519().map_err(|_| ())?
            } else {
                AgeKey::generate_hybrid().map_err(|_| ())?
            };
            success(json!({"identity": key.private_key, "recipient": key.public_key}))
        }
        "encrypt" => {
            let recipient = AgeRecipient::from_public_key(
                request["recipient"].as_str().ok_or(())?,
            )
            .map_err(|_| ())?;
            let plaintext = STANDARD
                .decode(request["plaintext"].as_str().ok_or(())?)
                .map_err(|_| ())?;
            let ciphertext = AgeFile::encrypt(&plaintext, &[recipient]).map_err(|_| ())?;
            success(json!({"ciphertext": STANDARD.encode(ciphertext)}))
        }
        "decrypt" => {
            let identity = AgeIdentity::from_private_key(
                request["identity"].as_str().ok_or(())?,
            )
            .map_err(|_| ())?;
            let ciphertext = STANDARD
                .decode(request["ciphertext"].as_str().ok_or(())?)
                .map_err(|_| ())?;
            match AgeFile::decrypt(&ciphertext, &[identity]) {
                Ok(plaintext) => success(json!({"plaintext": STANDARD.encode(plaintext)})),
                Err(error) => match rejection_kind(&error) {
                    Some(kind) => rejection(kind),
                    None => return Err(()),
                },
            }
        }
        "pass-encrypt" => {
            let recipient = AgeRecipient::from_passphrase(
                request["passphrase"].as_str().ok_or(())?,
                10,
            )
            .map_err(|_| ())?;
            let plaintext = STANDARD
                .decode(request["plaintext"].as_str().ok_or(())?)
                .map_err(|_| ())?;
            let ciphertext = AgeFile::encrypt(&plaintext, &[recipient]).map_err(|_| ())?;
            success(json!({"ciphertext": STANDARD.encode(ciphertext)}))
        }
        "pass-decrypt" => {
            let identity = AgeIdentity::from_passphrase(
                request["passphrase"].as_str().ok_or(())?,
            )
            .map_err(|_| ())?;
            let ciphertext = STANDARD
                .decode(request["ciphertext"].as_str().ok_or(())?)
                .map_err(|_| ())?;
            match AgeFile::decrypt(&ciphertext, &[identity]) {
                Ok(plaintext) => success(json!({"plaintext": STANDARD.encode(plaintext)})),
                Err(error) => match rejection_kind(&error) {
                    Some(kind) => rejection(kind),
                    None => return Err(()),
                },
            }
        }
        _ => return Err(()),
    };
    Ok(output)
}

fn success(value: Value) -> Value {
    json!({"ok": true, "value": value})
}

fn rejection(kind: &str) -> Value {
    json!({"ok": false, "error": {"kind": kind}})
}

fn rejection_kind(error: &AgeError) -> Option<&'static str> {
    match error {
        AgeError::Truncated => Some("truncated"),
        AgeError::NoMatchingIdentity => Some("identity_mismatch"),
        AgeError::InvalidFormat(_) | AgeError::InvalidHeader(_) | AgeError::InvalidMac => {
            Some("malformed")
        }
        AgeError::AuthenticationFailed => Some("authentication_failed"),
        _ => None,
    }
}

fn run_failure_control(mode: &str) -> ! {
    match mode {
        "crash" => std::process::exit(73),
        "timeout" => {
            thread::sleep(Duration::from_secs(10));
            println!("{}", success(json!({"control": true})));
        }
        "invalid-json" => println!("not-json"),
        "missing-capability" => println!("{}", rejection("unsupported")),
        "unexpected-error" => println!("{}", rejection("operation_failed")),
        _ => std::process::exit(74),
    }
    std::process::exit(0);
}
