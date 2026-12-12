use {
    base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    },
    hpke::{
        Deserializable, Kem as KemTrait, OpModeR, Serializable,
        aead::ChaCha20Poly1305,
        kdf::HkdfSha256,
        kem::{DhP256HkdfSha256, MlKem768P256},
    },
    neotales_age::AgeRecipient,
    p256::{PublicKey, elliptic_curve::sec1::ToSec1Point},
    serde_json::{Value, json},
    std::{
        io::{BufRead, BufReader, Write},
        process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    },
};

#[derive(Debug, PartialEq, Eq)]
enum FailureKind {
    TagV2Mismatch,
}

struct NodePeer {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl NodePeer {
    fn start() -> Self {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let script = manifest.join("peer.mjs");
        let mut child = Command::new("node")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start Node peer");
        let input = child.stdin.take().expect("piped stdin");
        let output = BufReader::new(child.stdout.take().expect("piped stdout"));
        Self {
            child,
            input: Some(input),
            output,
        }
    }

    fn encrypt(&mut self, kind: &str, recipient: &str) -> Vec<u8> {
        let input = self.input.as_mut().expect("Node peer stdin remains open");
        serde_json::to_writer(
            &mut *input,
            &json!({ "kind": kind, "recipient": recipient }),
        )
        .expect("write public request");
        input.write_all(b"\n").expect("terminate request");
        input.flush().expect("flush request");
        let mut line = String::new();
        self.output
            .read_line(&mut line)
            .expect("read ciphertext response");
        let response: Value = serde_json::from_str(&line).expect("parse ciphertext response");
        STANDARD
            .decode(response["ciphertext"].as_str().expect("ciphertext field"))
            .expect("decode ciphertext")
    }
}

impl Drop for NodePeer {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}

fn stanza(ciphertext: &[u8]) -> (String, Vec<u8>, Vec<u8>, Vec<u8>) {
    let header_end = ciphertext
        .windows(5)
        .position(|window| window == b"\n--- ")
        .expect("age file header terminator");
    let text = std::str::from_utf8(&ciphertext[..header_end]).expect("age file header is ASCII");
    let mut lines = text.lines();
    let stanza_line = lines
        .find(|line| line.starts_with("-> "))
        .expect("recipient stanza");
    let mut fields = stanza_line.split_ascii_whitespace();
    let stanza_type = fields.nth(1).expect("stanza type").to_owned();
    let tag = STANDARD_NO_PAD
        .decode(fields.next().expect("tag"))
        .expect("base64 tag");
    let encapsulated = STANDARD_NO_PAD
        .decode(fields.next().expect("encapsulated key"))
        .expect("base64 encapsulated key");
    let body = STANDARD_NO_PAD
        .decode(lines.next().expect("wrapped file key"))
        .expect("base64 wrapped file key");
    (stanza_type, tag, encapsulated, body)
}

fn check_tag(
    recipient: &AgeRecipient,
    encapsulated: &[u8],
    observed: &[u8],
) -> Result<(), FailureKind> {
    if recipient
        .tag_v2_bytes(encapsulated)
        .expect("Rust TagV2 computation")
        .as_slice()
        == observed
    {
        Ok(())
    } else {
        Err(FailureKind::TagV2Mismatch)
    }
}

fn verify_header(
    recipient: &AgeRecipient,
    expected_type: &str,
    ciphertext: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (stanza_type, tag, encapsulated, body) = stanza(ciphertext);
    assert_eq!(stanza_type, expected_type);
    check_tag(recipient, &encapsulated, &tag).expect("TagV2 matches Rust");

    let mut changed_tag = tag.clone();
    changed_tag[0] ^= 1;
    assert_eq!(
        check_tag(recipient, &encapsulated, &changed_tag),
        Err(FailureKind::TagV2Mismatch),
        "mutated TagV2 must fail as TagV2Mismatch",
    );
    (encapsulated, body)
}

fn verify_classic(peer: &mut NodePeer, kind: &str) {
    let (private_key, public_key) = <DhP256HkdfSha256 as KemTrait>::gen_keypair();
    let uncompressed = public_key.to_bytes();
    let compressed = PublicKey::from_sec1_bytes(&uncompressed)
        .expect("generated P-256 public key")
        .to_sec1_point(true);
    #[allow(deprecated)]
    let recipient = AgeRecipient::from_p256_tag_public_key_bytes(compressed.as_bytes())
        .expect("construct tagged P-256 recipient");
    let recipient_text = recipient.to_public_key().expect("encode public recipient");
    let ciphertext = peer.encrypt(kind, &recipient_text);
    let (encapsulated, body) = verify_header(&recipient, "p256tagv2", &ciphertext);
    let enc =
        <<DhP256HkdfSha256 as KemTrait>::EncappedKey as Deserializable>::from_bytes(&encapsulated)
            .expect("parse Rust P-256 HPKE encapsulation");
    let mut context = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, DhP256HkdfSha256>(
        &OpModeR::Base,
        &private_key,
        &enc,
        b"age-encryption.org/p256tagv2",
    )
    .expect("set up Rust P-256 HPKE receiver");
    assert_eq!(
        context
            .open(&body, &[])
            .expect("open Rust P-256 HPKE stanza")
            .len(),
        16
    );
}

fn verify_hybrid(peer: &mut NodePeer, kind: &str) {
    let (private_key, public_key) = <MlKem768P256 as KemTrait>::gen_keypair();
    let recipient =
        AgeRecipient::from_tagged_hybrid_public_key_bytes(public_key.to_bytes().as_slice())
            .expect("construct tagged hybrid recipient");
    let recipient_text = recipient.to_public_key().expect("encode public recipient");
    let ciphertext = peer.encrypt(kind, &recipient_text);
    let (encapsulated, body) = verify_header(&recipient, "mlkem768p256tagv2", &ciphertext);
    let enc =
        <<MlKem768P256 as KemTrait>::EncappedKey as Deserializable>::from_bytes(&encapsulated)
            .expect("parse Rust hybrid HPKE encapsulation");
    let mut context = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, MlKem768P256>(
        &OpModeR::Base,
        &private_key,
        &enc,
        b"age-encryption.org/mlkem768p256tagv2",
    )
    .expect("set up Rust hybrid HPKE receiver");
    assert_eq!(
        context
            .open(&body, &[])
            .expect("open Rust hybrid HPKE stanza")
            .len(),
        16
    );
}

#[test]
fn tagged_v2_public_npm_artifact_interoperates_with_rust() {
    let mut peer = NodePeer::start();
    verify_classic(&mut peer, "byte");
    verify_classic(&mut peer, "stream");
    verify_hybrid(&mut peer, "byte");
    verify_hybrid(&mut peer, "stream");
}
