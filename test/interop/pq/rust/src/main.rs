use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{
    EncodedVerifyingKey, Generate, Keypair, MlDsa44, Signature, SigningKey, VerifyingKey,
};
use neotales_x509::{
    ML_DSA_44_ALGORITHM_IDENTIFIER, ML_DSA_44_OID, ML_KEM_768_ALGORITHM_IDENTIFIER,
};
use std::{env, fs, process};
use yasna::models::ObjectIdentifier;

fn spki(key: &[u8]) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            let arcs = ML_DSA_44_OID
                .split('.')
                .map(|arc| arc.parse::<u64>().unwrap())
                .collect::<Vec<_>>();
            w.next()
                .write_sequence(|w| w.next().write_oid(&ObjectIdentifier::from_slice(&arcs)));
            w.next().write_bitvec_bytes(key, key.len() * 8);
        })
    })
}
fn name(label: &str) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_set(|w| {
                w.next().write_sequence(|w| {
                    w.next()
                        .write_oid(&ObjectIdentifier::from_slice(&[2, 5, 4, 3]));
                    w.next().write_utf8_string(label);
                })
            })
        })
    })
}
fn algorithm() -> Vec<u8> {
    ML_DSA_44_ALGORITHM_IDENTIFIER.to_vec()
}
fn tbs(key: &[u8], changed: bool) -> Vec<u8> {
    let issuer = name(if changed {
        "Altered Rust Issuer"
    } else {
        "Interop Rust Issuer"
    });
    let subject = name("Interop Rust Subject");
    let public = spki(key);
    const VALIDITY: &[u8] = &[
        0x30, 0x1e, 0x17, 0x0d, b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', 0x17, 0x0d, b'2', b'7', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z',
    ];
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next()
                .write_tagged(yasna::Tag::context(0), |w| w.write_u64(2));
            w.next().write_u64(7);
            w.next().write_der(&algorithm());
            w.next().write_der(&issuer);
            w.next().write_der(VALIDITY);
            w.next().write_der(&subject);
            w.next().write_der(&public);
        })
    })
}
fn cert(tbs: &[u8], sig: &[u8]) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_der(tbs);
            w.next().write_der(&algorithm());
            w.next().write_bitvec_bytes(sig, sig.len() * 8);
        })
    })
}
fn extract(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    yasna::parse_der(data, |r| {
        r.read_sequence(|r| {
            let tbs = r.next().read_der()?;
            let signature_algorithm = r.next().read_der()?;
            let (sig, bit_len) = r.next().read_bitvec_bytes()?;
            if bit_len != sig.len() * 8 {
                return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
            }
            Ok((tbs, signature_algorithm, sig))
        })
    })
    .map_err(|e| format!("invalid DER certificate: {e}"))
}

fn certificate_profile(tbs: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    yasna::parse_der(tbs, |r| {
        r.read_sequence(|r| {
            r.next().read_der()?; // version
            r.next().read_der()?; // serial number
            let signature_algorithm = r.next().read_der()?;
            r.next().read_der()?; // issuer
            r.next().read_der()?; // validity
            r.next().read_der()?; // subject
            let subject_spki = r.next().read_der()?;
            // The test certificate carries extensions after its subject SPKI.
            while r.read_optional(|field| field.read_der())?.is_some() {}
            Ok((signature_algorithm, subject_spki))
        })
    })
    .map_err(|error| format!("invalid TBS certificate structure: {error:?}"))
}

fn require_mlkem768_subject(spki: &[u8]) -> Result<(), String> {
    yasna::parse_der(spki, |r| {
        r.read_sequence(|r| {
            let algorithm_identifier = r.next().read_der()?;
            let (key, bit_len) = r.next().read_bitvec_bytes()?;
            if bit_len != key.len() * 8
                || algorithm_identifier != ML_KEM_768_ALGORITHM_IDENTIFIER
                || key.len() != 1184
            {
                return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
            }
            Ok(())
        })
    })
    .map_err(|_| "subject SPKI is not the expected parameter-absent ML-KEM-768 profile".to_string())
}

fn main() {
    let result = (|| -> Result<(), String> {
        let args: Vec<_> = env::args().collect();
        let mode = args.get(1).ok_or("mode required")?;
        let path = args.get(2).ok_or("certificate path required")?;
        if mode == "issue" {
            // Generate an ephemeral test key; key material stays process-local and is never serialized.
            let signer = SigningKey::<MlDsa44>::generate();
            let vk = signer.verifying_key();
            let encoded_tbs = tbs(vk.encode().as_slice(), false);
            let signature = signer.sign(&encoded_tbs);
            fs::write(path, cert(&encoded_tbs, signature.encode().as_slice()))
                .map_err(|e| e.to_string())?;
            fs::write(
                args.get(3).ok_or("SPKI path required")?,
                spki(vk.encode().as_slice()),
            )
            .map_err(|e| e.to_string())?;
        } else if mode == "verify" {
            let (encoded_tbs, outer_signature_algorithm, sig) =
                extract(&fs::read(path).map_err(|e| e.to_string())?)?;
            if outer_signature_algorithm != ML_DSA_44_ALGORITHM_IDENTIFIER {
                return Err("outer signature algorithm is not parameter-absent ML-DSA-44".into());
            }
            let (tbs_signature_algorithm, subject_spki) = certificate_profile(&encoded_tbs)?;
            if tbs_signature_algorithm != ML_DSA_44_ALGORITHM_IDENTIFIER {
                return Err("TBS signature algorithm is not parameter-absent ML-DSA-44".into());
            }
            require_mlkem768_subject(&subject_spki)?;
            let issuer_spki = fs::read(args.get(3).ok_or("issuer SPKI path required")?)
                .map_err(|e| e.to_string())?;
            let (oid, key) = yasna::parse_der(&issuer_spki, |r| {
                r.read_sequence(|r| {
                    let oid = r.next().read_sequence(|a| a.next().read_oid())?;
                    let (key, bit_len) = r.next().read_bitvec_bytes()?;
                    if bit_len != key.len() * 8 {
                        return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
                    }
                    Ok((oid, key))
                })
            })
            .map_err(|e| format!("invalid issuer SPKI: {e}"))?;
            if oid.to_string() != ML_DSA_44_OID {
                return Err(format!("unexpected issuer OID {oid}"));
            }
            let encoded_key: EncodedVerifyingKey<MlDsa44> = key
                .as_slice()
                .try_into()
                .map_err(|_| "wrong public-key length")?;
            let vk = VerifyingKey::<MlDsa44>::decode(&encoded_key);
            let signature = Signature::<MlDsa44>::try_from(sig.as_slice())
                .map_err(|_| "wrong signature encoding")?;
            vk.verify(&encoded_tbs, &signature)
                .map_err(|_| "RustCrypto signature verification failed")?;
            let mut modified_tbs = encoded_tbs.clone();
            let last_byte = modified_tbs
                .last_mut()
                .ok_or("received TBS certificate is empty")?;
            *last_byte ^= 1;
            if vk.verify(&modified_tbs, &signature).is_ok() {
                return Err("signature verified after received TBS mutation".into());
            }
        } else {
            return Err("mode must be issue or verify".into());
        }
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("{error}");
        process::exit(1);
    }
}
