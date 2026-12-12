use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use neotales_x509::{
    CertificateBuilder, DistinguishedName, ExtendedKeyUsage, KeyUsage, SubjectAltName,
};
use time::{Duration, OffsetDateTime};
use x509_parser::cri_attributes::ParsedCriAttribute;
use x509_parser::extensions::{GeneralName, ParsedExtension, X509Extension};
use x509_parser::prelude::{FromDer, X509Certificate, X509CertificationRequest};

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("produce") => produce(),
        Some("consume") => consume(),
        _ => panic!("expected produce or consume"),
    }
}

fn name(value: &str) -> DistinguishedName {
    DistinguishedName::parse(value).expect("synthetic test DN")
}

fn assert_requested_profile(extensions: &[X509Extension<'_>], context: &str) {
    let aia = extensions
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.1")
        .unwrap_or_else(|| panic!("{context}: AIA extension missing"));
    assert!(
        !aia.critical,
        "{context}: AIA extension must be noncritical"
    );
    let ParsedExtension::AuthorityInfoAccess(aia_value) = aia.parsed_extension() else {
        panic!("{context}: AIA extension did not parse");
    };
    assert!(
        aia_value.accessdescs.iter().any(|description| {
            description.access_method.to_id_string() == "1.3.6.1.5.5.7.48.1"
                && matches!(
                    &description.access_location,
                    GeneralName::URI(uri) if *uri == "https://ocsp.synthetic.test/status"
                )
        }),
        "{context}: OCSP AIA URI missing"
    );
    assert!(
        aia_value.accessdescs.iter().any(|description| {
            description.access_method.to_id_string() == "1.3.6.1.5.5.7.48.2"
                && matches!(
                    &description.access_location,
                    GeneralName::URI(uri) if *uri == "https://issuer.synthetic.test/ca.der"
                )
        }),
        "{context}: CA Issuers AIA URI missing"
    );

    let policies = extensions
        .iter()
        .find(|extension| extension.oid.to_id_string() == "2.5.29.32")
        .unwrap_or_else(|| panic!("{context}: certificate policies extension missing"));
    assert!(
        !policies.critical,
        "{context}: policy extension must be noncritical"
    );
    let ParsedExtension::CertificatePolicies(policy_values) = policies.parsed_extension() else {
        panic!("{context}: certificate policies extension did not parse");
    };
    assert!(
        policy_values
            .iter()
            .any(|policy| policy.policy_id.to_id_string() == "1.3.6.1.4.1.55555.1"),
        "{context}: requested certificate policy missing"
    );

    let custom = extensions
        .iter()
        .find(|extension| extension.oid.to_id_string() == "1.3.6.1.4.1.55555.42")
        .unwrap_or_else(|| panic!("{context}: custom DER extension missing"));
    assert!(
        !custom.critical,
        "{context}: custom extension must be noncritical"
    );
    assert_eq!(
        custom.value, b"\x0c\x11interop-synthetic",
        "{context}: custom DER extension value changed"
    );
}

fn produce() {
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds");
    let start = now - Duration::minutes(5);
    let root_end = now + Duration::days(5);
    let intermediate_end = now + Duration::days(3);
    let leaf_end = now + Duration::hours(12);
    let root = CertificateBuilder::new()
        .subject(name("CN=Rust Synthetic Root"))
        .validity(start, root_end)
        .ca(Some(1))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN, true)
        .generate_ed25519()
        .expect("root key")
        .build()
        .expect("root certificate");
    let intermediate = CertificateBuilder::new()
        .subject(name("CN=Rust Synthetic Intermediate"))
        .validity(start, intermediate_end)
        .ca(Some(0))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN, true)
        .extended_key_usage(&[ExtendedKeyUsage::ServerAuth], false)
        .san(&[SubjectAltName::Dns("rust-ca.synthetic.test".into())])
        .generate_ecdsa_p256()
        .expect("intermediate key")
        .issuer(&root)
        .expect("root issuer")
        .build()
        .expect("intermediate certificate");
    let leaf = CertificateBuilder::new()
        .subject(name("CN=rust-service.synthetic.test"))
        .validity(start, leaf_end)
        .key_usage(KeyUsage::DIGITAL_SIGNATURE, true)
        .extended_key_usage(&[ExtendedKeyUsage::ServerAuth], false)
        .san(&[
            SubjectAltName::Dns("rust-service.synthetic.test".into()),
            SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ])
        .generate_ed25519()
        .expect("leaf key")
        .issuer(&intermediate)
        .expect("intermediate issuer")
        .build()
        .expect("leaf certificate");
    let csr = CertificateBuilder::new()
        .subject(name("CN=rust-request.synthetic.test"))
        .san(&[SubjectAltName::Dns("requested.synthetic.test".into())])
        .generate_ecdsa_p384()
        .expect("CSR key")
        .build_request()
        .expect("CSR");
    let common_root = CertificateBuilder::new()
        .subject(name("CN=Rust ECDSA Common Root"))
        .validity(start, root_end)
        .ca(Some(1))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN, true)
        .generate_ecdsa_p256()
        .expect("common root key")
        .build()
        .expect("common root certificate");
    let common_intermediate = CertificateBuilder::new()
        .subject(name("CN=Rust ECDSA Common Intermediate"))
        .validity(start, intermediate_end)
        .ca(Some(0))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN, true)
        .generate_ecdsa_p256()
        .expect("common intermediate key")
        .issuer(&common_root)
        .expect("common root issuer")
        .build()
        .expect("common intermediate certificate");
    let common_leaf = CertificateBuilder::new()
        .subject(name("CN=rust-common.synthetic.test"))
        .validity(start, leaf_end)
        .key_usage(KeyUsage::DIGITAL_SIGNATURE, true)
        .extended_key_usage(&[ExtendedKeyUsage::ServerAuth], false)
        .san(&[
            SubjectAltName::Dns("rust-common.synthetic.test".into()),
            SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ])
        .generate_ecdsa_p256()
        .expect("common leaf key")
        .issuer(&common_intermediate)
        .expect("common intermediate issuer")
        .build()
        .expect("common leaf certificate");
    for (label, bytes) in [
        ("RUST_ROOT", root.certificate.der.as_slice()),
        ("RUST_INTERMEDIATE", intermediate.certificate.der.as_slice()),
        ("RUST_LEAF", leaf.certificate.der.as_slice()),
        ("RUST_CSR", csr.der.as_slice()),
        ("COMMON_ROOT", common_root.certificate.der.as_slice()),
        (
            "COMMON_INTERMEDIATE",
            common_intermediate.certificate.der.as_slice(),
        ),
        ("COMMON_LEAF", common_leaf.certificate.der.as_slice()),
    ] {
        println!("{label}={}", hex(bytes));
    }
}

fn consume() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("stdin");
    let records: BTreeMap<_, _> = input
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            Some((key.to_owned(), unhex(value)))
        })
        .collect();
    let cert = |name: &str| {
        X509Certificate::from_der(records.get(name).expect("required public DER").as_slice())
            .expect("JS certificate DER")
            .1
    };
    let root = cert("JS_ROOT");
    let intermediate = cert("JS_INTERMEDIATE");
    let leaf = cert("JS_LEAF");
    let csr_issued = cert("JS_CSR_ISSUED");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;

    root.verify_signature(None)
        .expect("cryptographically verify JS root self-signature");
    intermediate
        .verify_signature(Some(root.public_key()))
        .expect("cryptographically verify JS intermediate signature");
    leaf.verify_signature(Some(intermediate.public_key()))
        .expect("cryptographically verify JS leaf signature");
    csr_issued
        .verify_signature(Some(intermediate.public_key()))
        .expect("cryptographically verify JS CSR-issued certificate signature");
    let js_csr_der = records.get("JS_CSR").expect("required JS CSR DER");
    let (_, js_csr) = X509CertificationRequest::from_der(js_csr_der).expect("parse JS CSR DER");
    js_csr
        .verify_signature()
        .expect("cryptographically verify JS CSR signature");
    let csr_requested_extensions = js_csr
        .certification_request_info
        .attributes()
        .iter()
        .find_map(|attribute| match attribute.parsed_attribute() {
            ParsedCriAttribute::ExtensionRequest(request) => Some(request.extensions.as_slice()),
            _ => None,
        })
        .expect("JS CSR requested extensions");
    assert_requested_profile(csr_requested_extensions, "JS CSR");
    let altered_csr_der = records
        .get("JS_TAMPERED_CSR")
        .expect("required altered JS CSR DER");
    let (_, altered_csr) =
        X509CertificationRequest::from_der(altered_csr_der).expect("parse altered JS CSR DER");
    assert!(
        altered_csr.verify_signature().is_err(),
        "Rust accepted a JS CSR with altered signature bytes"
    );
    let tampered_leaf = cert("JS_TAMPERED_LEAF");
    assert!(
        tampered_leaf
            .verify_signature(Some(intermediate.public_key()))
            .is_err(),
        "Rust accepted a JS certificate with an altered signature"
    );

    let root_bc = root
        .basic_constraints()
        .expect("root BC parse")
        .expect("root BC");
    assert!(
        root_bc.value.ca && root_bc.critical,
        "JS root BC must be critical CA"
    );
    assert_eq!(
        root_bc.value.path_len_constraint,
        Some(1),
        "JS root pathLen"
    );
    let intermediate_bc = intermediate
        .basic_constraints()
        .expect("intermediate BC parse")
        .expect("intermediate BC");
    assert!(
        intermediate_bc.value.ca && intermediate_bc.critical,
        "JS intermediate BC must be critical CA"
    );
    assert_eq!(
        intermediate_bc.value.path_len_constraint,
        Some(0),
        "JS intermediate pathLen"
    );
    let leaf_bc = leaf
        .basic_constraints()
        .expect("leaf BC parse")
        .expect("leaf BC");
    assert!(
        !leaf_bc.value.ca && leaf_bc.value.path_len_constraint.is_none(),
        "JS leaf CA/pathLen profile"
    );

    let intermediate_ku = intermediate
        .key_usage()
        .expect("intermediate KU parse")
        .expect("intermediate KU");
    assert!(
        intermediate_ku.value.key_cert_sign(),
        "JS intermediate keyCertSign missing"
    );
    let leaf_ku = leaf.key_usage().expect("leaf KU parse").expect("leaf KU");
    assert!(
        leaf_ku.value.digital_signature(),
        "JS leaf digitalSignature missing"
    );
    assert!(
        !leaf_ku.value.key_cert_sign(),
        "JS leaf must not have keyCertSign"
    );
    assert_requested_profile(leaf.extensions(), "JS-generated leaf");

    let intermediate_san = intermediate
        .subject_alternative_name()
        .expect("intermediate SAN parse")
        .expect("intermediate SAN");
    assert!(
        intermediate_san.value.general_names.iter().any(
            |name| matches!(name, GeneralName::DNSName(value) if *value == "js-ca.synthetic.test")
        ),
        "JS intermediate DNS SAN missing"
    );
    let intermediate_eku = intermediate
        .extended_key_usage()
        .expect("intermediate EKU parse")
        .expect("intermediate EKU");
    assert!(
        intermediate_eku.value.server_auth,
        "JS intermediate serverAuth EKU missing"
    );

    let leaf_san = leaf
        .subject_alternative_name()
        .expect("leaf SAN parse")
        .expect("leaf SAN");
    assert!(
        leaf_san.value.general_names.iter().any(
            |name| matches!(name, GeneralName::DNSName(value) if *value == "service.synthetic.test")
        ),
        "JS leaf service SAN missing"
    );
    assert!(
        leaf_san.value.general_names.iter().any(
            |name| matches!(name, GeneralName::IPAddress(value) if value.as_ref() == [127, 0, 0, 1])
        ),
        "JS leaf IPv4 SAN missing"
    );
    let leaf_eku = leaf
        .extended_key_usage()
        .expect("leaf EKU parse")
        .expect("leaf EKU");
    assert!(leaf_eku.value.server_auth, "JS leaf serverAuth EKU missing");
    assert!(
        leaf.validity().not_before.timestamp() <= now
            && leaf.validity().not_after.timestamp() > now,
        "JS leaf validity window does not include current time"
    );

    let requested_csr = records.get("RUST_CSR").expect("Rust CSR public DER");
    assert!(!requested_csr.is_empty(), "Rust CSR missing");
    let csr_issued_san = csr_issued
        .subject_alternative_name()
        .expect("CSR-issued SAN parse")
        .expect("CSR-issued SAN");
    assert!(csr_issued_san.value.general_names.iter().any(|name|
        matches!(name, GeneralName::DNSName(value) if *value == "authorized.synthetic.test")),
        "JS-authorized CSR SAN missing in Rust parse");
    assert!(!csr_issued_san.value.general_names.iter().any(|name|
        matches!(name, GeneralName::DNSName(value) if *value == "requested.synthetic.test")),
        "Rust CSR's unapproved SAN was copied into issued cert");

    // Parse the independent .NET public certificate with the same Rust parser.
    let dotnet_der = records
        .get("DOTNET_CERT")
        .expect("required .NET public certificate DER");
    let (_, independent) =
        X509Certificate::from_der(dotnet_der).expect("parse .NET public certificate");
    assert!(
        independent
            .subject()
            .to_string()
            .contains("dotnet.synthetic.test"),
        ".NET certificate subject did not parse in Rust"
    );
    independent
        .verify_signature(None)
        .expect("cryptographically verify .NET self-signature");
    let tampered_dotnet = cert("DOTNET_TAMPERED_CERT");
    assert!(
        tampered_dotnet.verify_signature(None).is_err(),
        "Rust accepted a .NET certificate with an altered signature"
    );
    let common_root = cert("COMMON_ROOT");
    let common_intermediate = cert("COMMON_INTERMEDIATE");
    let common_leaf = cert("COMMON_LEAF");
    assert!(
        common_root
            .basic_constraints()
            .expect("common root BC")
            .expect("common root BC")
            .value
            .ca,
        "Rust common root CA constraint missing"
    );
    assert!(
        common_intermediate
            .basic_constraints()
            .expect("common intermediate BC")
            .expect("common intermediate BC")
            .critical,
        "Rust common intermediate basic constraints are not critical"
    );
    assert!(
        common_leaf
            .extended_key_usage()
            .expect("common leaf EKU")
            .expect("common leaf EKU")
            .value
            .server_auth,
        "Rust common leaf serverAuth EKU missing"
    );
    assert!(common_leaf.subject_alternative_name().expect("common leaf SAN").expect("common leaf SAN")
        .value.general_names.iter().any(|name|
            matches!(name, GeneralName::DNSName(value) if *value == "rust-common.synthetic.test")),
        "Rust common leaf DNS SAN missing");
    println!("Rust x509-parser accepted JS-issued CA/leaf/CSR profile and extension semantics.");
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(
        text.len() % 2 == 0,
        "hex must have an even number of digits"
    );
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => panic!("invalid hex digit"),
            };
            digit(pair[0]) * 16 + digit(pair[1])
        })
        .collect()
}
