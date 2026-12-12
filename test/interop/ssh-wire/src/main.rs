use std::{env, fs, path::Path};

use neotales_x509::ssh::{from_authorized_key, from_ssh_wire, to_authorized_key, to_ssh_wire};

fn read(path: &str) -> Vec<u8> {
    fs::read(path).expect("read public test input")
}

fn write(path: &Path, name: &str, bytes: &[u8]) {
    fs::write(path.join(name), bytes).expect("write interop output")
}

fn round_trip(arguments: &[String]) {
    let certificate = read(&arguments[2]);
    let javascript_wire = read(&arguments[3]);
    let javascript_text = fs::read_to_string(&arguments[4]).expect("read authorized-key text");
    let output = Path::new(&arguments[5]);

    let rust_wire = to_ssh_wire(&certificate).expect("encode Rust legacy wire");
    let rust_text = to_authorized_key(&certificate).expect("encode Rust authorized-key text");
    let decoded_javascript_wire =
        from_ssh_wire(&javascript_wire).expect("decode JavaScript legacy wire");
    let decoded_javascript_text =
        from_authorized_key(&javascript_text).expect("decode JavaScript authorized-key text");
    let decoded_rust_wire = from_ssh_wire(&rust_wire).expect("decode Rust legacy wire");
    let decoded_rust_text = from_authorized_key(&rust_text).expect("decode Rust text");

    write(output, "rust-wire.bin", &rust_wire);
    write(output, "rust-authorized.txt", rust_text.as_bytes());
    write(output, "decoded-js-wire.der", &decoded_javascript_wire);
    write(output, "decoded-js-authorized.der", &decoded_javascript_text);
    write(output, "decoded-rust-wire.der", &decoded_rust_wire);
    write(output, "decoded-rust-authorized.der", &decoded_rust_text);
}

fn assert_legacy_rejects_rfc6187(path: &str) {
    if from_ssh_wire(&read(path)).is_ok() {
        panic!("legacy two-string parser unexpectedly accepted RFC 6187 framing");
    }
}

fn main() {
    let arguments: Vec<String> = env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some("round-trip") if arguments.len() == 6 => round_trip(&arguments),
        Some("reject-rfc6187") if arguments.len() == 3 => {
            assert_legacy_rejects_rfc6187(&arguments[2]);
        }
        _ => panic!("usage: ssh-wire-interop round-trip DER JS_WIRE JS_TEXT OUTPUT_DIR | reject-rfc6187 RFC_WIRE"),
    }
}
