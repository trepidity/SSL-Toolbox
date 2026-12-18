use anyhow::{Context, Result};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::ssl::SslRef;
use openssl::x509::X509VerifyResult;
use openssl::x509::{X509, X509Ref};
use std::collections::HashSet;
use std::net::IpAddr;

use crate::CertDetails;

/// Extract SANs from an X509 certificate into a formatted string list.
pub fn extract_sans(cert: &X509Ref) -> Vec<String> {
    let mut sans = Vec::new();
    if let Some(san_ext) = cert.subject_alt_names() {
        for n in san_ext {
            if let Some(dns) = n.dnsname() {
                sans.push(format!("DNS: {}", dns));
            } else if let Some(ip) = n.ipaddress() {
                let addr = match ip.len() {
                    4 => IpAddr::V4(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])),
                    16 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(ip);
                        IpAddr::V6(std::net::Ipv6Addr::from(octets))
                    }
                    _ => continue,
                };
                sans.push(format!("IP: {}", addr));
            } else if let Some(email) = n.email() {
                sans.push(format!("Email: {}", email));
            } else if let Some(uri) = n.uri() {
                sans.push(format!("URI: {}", uri));
            }
        }
    }
    sans
}

/// Extract the issuer CN (or Organization as fallback) from an X509 certificate.
fn extract_issuer_cn(cert: &X509Ref) -> String {
    let issuer = cert.issuer_name();
    issuer
        .entries()
        .find(|entry| entry.object().nid() == Nid::COMMONNAME)
        .and_then(|entry| entry.data().as_utf8().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            issuer
                .entries()
                .find(|entry| entry.object().nid() == Nid::ORGANIZATIONNAME)
                .and_then(|entry| entry.data().as_utf8().ok())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "Unknown".to_string())
        })
}

fn extract_signature_algorithm(cert: &X509Ref) -> String {
    cert.signature_algorithm()
        .object()
        .nid()
        .long_name()
        .ok()
        .unwrap_or("Unknown")
        .to_string()
}

fn extract_public_key_bits(cert: &X509Ref) -> u32 {
    cert.public_key().map(|key| key.bits()).unwrap_or(0)
}

/// Subject public key algorithm of a certificate, named per EPV-SPEC-001.
///
/// Read from the SubjectPublicKeyInfo algorithm OID in the certificate DER, so it
/// covers key types (ML-DSA, SLH-DSA) that `PKey::id` does not name.
fn extract_public_key_algorithm(cert: &X509Ref) -> String {
    cert.to_der()
        .ok()
        .and_then(|der| spki_algorithm_oid(&der))
        .map(|oid| public_key_algorithm_from_oid(&oid))
        .unwrap_or_else(|| "Unknown".to_string())
}

/// Curve of an EC subject public key, `None` for any other key type
/// (EPV-SPEC-002).
///
/// The NIST curves are named `P-256`, `P-384` and `P-521`; any other named curve
/// gets OpenSSL's short name. A key with explicit curve parameters has no curve
/// name and yields `None`.
fn extract_public_key_curve(cert: &X509Ref) -> Option<String> {
    let key = cert.public_key().ok()?;
    let nid = key.ec_key().ok()?.group().curve_name()?;
    Some(match nid {
        Nid::X9_62_PRIME256V1 => "P-256".to_string(),
        Nid::SECP384R1 => "P-384".to_string(),
        Nid::SECP521R1 => "P-521".to_string(),
        other => other.short_name().ok()?.to_string(),
    })
}

const SLH_DSA_PARAMETER_SETS: [&str; 12] = [
    "SHA2-128s",
    "SHA2-128f",
    "SHA2-192s",
    "SHA2-192f",
    "SHA2-256s",
    "SHA2-256f",
    "SHAKE-128s",
    "SHAKE-128f",
    "SHAKE-192s",
    "SHAKE-192f",
    "SHAKE-256s",
    "SHAKE-256f",
];

/// Name for a SubjectPublicKeyInfo algorithm OID (dotted form).
fn public_key_algorithm_from_oid(oid: &str) -> String {
    const NIST_SIG: &str = "2.16.840.1.101.3.4.3.";
    match oid {
        "1.2.840.113549.1.1.1" => return "RSA".to_string(),
        "1.2.840.113549.1.1.10" => return "RSA-PSS".to_string(),
        "1.2.840.10045.2.1" => return "EC".to_string(),
        "1.3.101.112" => return "Ed25519".to_string(),
        "1.3.101.113" => return "Ed448".to_string(),
        "1.2.840.10040.4.1" => return "DSA".to_string(),
        _ => {}
    }
    if let Some(arc) = oid
        .strip_prefix(NIST_SIG)
        .and_then(|arc| arc.parse::<usize>().ok())
    {
        match arc {
            17 => return "ML-DSA-44".to_string(),
            18 => return "ML-DSA-65".to_string(),
            19 => return "ML-DSA-87".to_string(),
            20..=31 => return format!("SLH-DSA-{}", SLH_DSA_PARAMETER_SETS[arc - 20]),
            _ => {}
        }
    }
    openssl::asn1::Asn1Object::from_str(oid)
        .ok()
        .map(|object| object.nid())
        .filter(|nid| *nid != Nid::UNDEF)
        .and_then(|nid| nid.short_name().ok())
        .unwrap_or("Unknown")
        .to_string()
}

/// One DER tag-length-value: `(tag, content, rest)`.
fn der_read(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, data) = data.split_first()?;
    let (&first, data) = data.split_first()?;
    let (len, data) = if first < 0x80 {
        (usize::from(first), data)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || data.len() < count {
            return None;
        }
        let (len_bytes, data) = data.split_at(count);
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte));
        (len, data)
    };
    if data.len() < len {
        return None;
    }
    let (content, rest) = data.split_at(len);
    Some((tag, content, rest))
}

/// Dotted-decimal form of DER OBJECT IDENTIFIER content octets.
fn der_oid_to_string(content: &[u8]) -> Option<String> {
    let mut arcs = Vec::new();
    let mut value: u64 = 0;
    for byte in content {
        value = value
            .checked_mul(128)?
            .checked_add(u64::from(byte & 0x7f))?;
        if byte & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    if content.last()? & 0x80 != 0 {
        return None;
    }
    let first = *arcs.first()?;
    let (a, b) = match first {
        0..=39 => (0, first),
        40..=79 => (1, first - 40),
        _ => (2, first - 80),
    };
    let mut parts = vec![a.to_string(), b.to_string()];
    parts.extend(arcs[1..].iter().map(u64::to_string));
    Some(parts.join("."))
}

/// The algorithm OID of a certificate's SubjectPublicKeyInfo, from its DER.
///
/// Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version OPTIONAL,
/// serial, signature, issuer, validity, subject, subjectPublicKeyInfo ... } ... }
fn spki_algorithm_oid(der: &[u8]) -> Option<String> {
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_VERSION: u8 = 0xa0;
    const TAG_OID: u8 = 0x06;

    let (tag, certificate, _) = der_read(der)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    let (tag, mut tbs, _) = der_read(certificate)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    let (tag, _, rest) = der_read(tbs)?;
    if tag == TAG_VERSION {
        tbs = rest;
    }
    // serial, signature, issuer, validity, subject
    for _ in 0..5 {
        tbs = der_read(tbs)?.2;
    }
    let (tag, spki, _) = der_read(tbs)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    let (tag, algorithm, _) = der_read(spki)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    let (tag, oid, _) = der_read(algorithm)?;
    if tag != TAG_OID {
        return None;
    }
    der_oid_to_string(oid)
}

fn extract_serial_number(cert: &X509Ref) -> String {
    cert.serial_number()
        .to_bn()
        .ok()
        .and_then(|bn| bn.to_hex_str().ok().map(|serial| serial.to_string()))
        .unwrap_or_else(|| "Unknown".to_string())
}

fn format_bytes_colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn format_fingerprint(cert: &X509Ref, digest: MessageDigest) -> String {
    cert.digest(digest)
        .ok()
        .map(|bytes| format_bytes_colon_hex(&bytes))
        .unwrap_or_else(|| "Unknown".to_string())
}

/// SHA-256 fingerprint of a SubjectPublicKeyInfo (SPKI) structure as colon-hex.
pub fn spki_sha256_hex(pkey: &openssl::pkey::PKeyRef<openssl::pkey::Public>) -> Result<String> {
    let der = pkey
        .public_key_to_der()
        .context("Failed to encode SubjectPublicKeyInfo as DER")?;
    let digest = openssl::hash::hash(MessageDigest::sha256(), &der)
        .context("Failed to hash SubjectPublicKeyInfo")?;
    Ok(format_bytes_colon_hex(&digest))
}

fn parse_cert_bundle(bytes: &[u8]) -> Result<Vec<X509>> {
    match X509::stack_from_pem(bytes) {
        Ok(certs) if !certs.is_empty() => Ok(certs),
        _ => Ok(vec![X509::from_der(bytes).context(
            "Failed to parse certificate file (tried PEM and DER)",
        )?]),
    }
}

fn bundle_leaf_index(certs: &[X509]) -> usize {
    if certs.len() <= 1 {
        0
    } else {
        certs
            .iter()
            .rposition(|cert| !issues_any_other(cert, certs))
            .unwrap_or(certs.len() - 1)
    }
}

pub(crate) fn split_cert_bundle(bytes: &[u8]) -> Result<(X509, Vec<X509>)> {
    let mut certs = parse_cert_bundle(bytes)?;
    let index = bundle_leaf_index(&certs);
    Ok((certs.remove(index), certs))
}

pub fn leaf_details_and_spki(bytes: &[u8]) -> Result<(CertDetails, String)> {
    let (cert, _) = split_cert_bundle(bytes)?;
    let key = cert.public_key()?;
    Ok((x509_to_cert_details(&cert), spki_sha256_hex(&key)?))
}

pub fn spki_sha256_from_cert_bytes(bytes: &[u8]) -> Result<String> {
    let (cert, _) = split_cert_bundle(bytes)?;
    let pkey = cert
        .public_key()
        .context("Failed to read certificate public key")?;
    spki_sha256_hex(&pkey)
}

pub fn spki_sha256_from_pkcs7(bytes: &[u8], der: bool) -> Result<String> {
    use openssl::pkcs7::Pkcs7;
    let bundle = if der {
        Pkcs7::from_der(bytes)
    } else {
        Pkcs7::from_pem(bytes)
    }?;
    let certificates = bundle
        .signed()
        .and_then(|signed| signed.certificates())
        .context("Missing PKCS#7 certificates")?;
    let certs: Vec<_> = certificates.iter().map(X509Ref::to_owned).collect();
    let leaf = certs
        .get(bundle_leaf_index(&certs))
        .context("Empty PKCS#7 certificate set")?;
    let key = leaf.public_key()?;
    spki_sha256_hex(&key)
}

/// Convert an X509Ref to a CertDetails struct. Single canonical implementation.
pub fn x509_to_cert_details(cert: &X509Ref) -> CertDetails {
    let subject = cert.subject_name();
    let common_name = subject
        .entries()
        .find(|entry| entry.object().nid() == Nid::COMMONNAME)
        .and_then(|entry| entry.data().as_utf8().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "N/A".to_string());

    let sans = extract_sans(cert);
    let not_before = cert.not_before().to_string();
    let not_after = cert.not_after().to_string();
    let issuer_cn = extract_issuer_cn(cert);
    let signature_algorithm = extract_signature_algorithm(cert);
    let public_key_bits = extract_public_key_bits(cert);
    let public_key_algorithm = extract_public_key_algorithm(cert);
    let public_key_curve = extract_public_key_curve(cert);
    let serial_number = extract_serial_number(cert);
    let sha1_fingerprint = format_fingerprint(cert, MessageDigest::sha1());
    let sha256_fingerprint = format_fingerprint(cert, MessageDigest::sha256());

    CertDetails {
        common_name,
        sans,
        not_before,
        not_after,
        issuer: issuer_cn,
        signature_algorithm,
        public_key_bits,
        public_key_algorithm,
        public_key_curve,
        serial_number,
        sha1_fingerprint,
        sha256_fingerprint,
    }
}

pub fn x509_to_pem_string(cert: &X509Ref) -> Result<String> {
    let pem = cert
        .to_pem()
        .context("Failed to encode certificate as PEM")?;
    String::from_utf8(pem).context("PEM certificate contained invalid UTF-8")
}

fn push_unique_cert(cert: &X509Ref, chain: &mut Vec<X509>, seen: &mut HashSet<Vec<u8>>) {
    let Ok(der) = cert.to_der() else {
        return;
    };

    if !seen.insert(der.clone()) {
        return;
    }

    if let Ok(owned) = X509::from_der(&der) {
        chain.push(owned);
    }
}

/// True when `issuer_candidate`'s subject DN matches `subject`'s issuer DN.
fn subject_matches_issuer(issuer_candidate: &X509Ref, subject: &X509Ref) -> bool {
    match (
        issuer_candidate.subject_name().to_der(),
        subject.issuer_name().to_der(),
    ) {
        (Ok(subject_der), Ok(issuer_der)) => subject_der == issuer_der,
        _ => false,
    }
}

/// True when `subject`'s signature verifies against `issuer_candidate`'s public key —
/// the only cryptographic issuer test in this module.
fn signed_by(subject: &X509Ref, issuer_candidate: &X509Ref) -> bool {
    issuer_candidate
        .public_key()
        .and_then(|key| subject.verify(&key))
        .unwrap_or(false)
}

/// True when `issuer_candidate` claims to be the issuer of `subject`.
///
/// `issued()` wraps OpenSSL's `X509_check_issued`, which compares names and, when
/// present, AKID/SKID and keyUsage — it does NOT verify the signature; nor does the
/// DN fallback. Name-level matching is intentional here: this predicate feeds leaf
/// inference, where "claims to issue" is the question being asked.
fn is_issuer_of(issuer_candidate: &X509Ref, subject: &X509Ref) -> bool {
    issuer_candidate.issued(subject) == X509VerifyResult::OK
        || subject_matches_issuer(issuer_candidate, subject)
}

fn cert_der(cert: &X509Ref) -> Option<Vec<u8>> {
    cert.to_der().ok()
}

/// Find the index of the cert that issued `current` among `candidates`, in three tiers:
/// 1. subject/issuer DN match plus actual signature verification (cryptographic);
/// 2. `X509_check_issued` — name and AKID/SKID/keyUsage consistency, no signature check;
/// 3. subject/issuer DN equality alone (display-ordering fallback for broken bundles).
fn find_issuer_index(current: &X509Ref, candidates: &[X509]) -> Option<usize> {
    if let Some(idx) = candidates.iter().position(|candidate| {
        subject_matches_issuer(candidate.as_ref(), current)
            && signed_by(current, candidate.as_ref())
    }) {
        return Some(idx);
    }

    if let Some(idx) = candidates
        .iter()
        .position(|candidate| candidate.issued(current) == X509VerifyResult::OK)
    {
        return Some(idx);
    }

    candidates
        .iter()
        .position(|candidate| subject_matches_issuer(candidate.as_ref(), current))
}

/// Whether `cert` issues any other certificate in `all` (by signature or DN).
fn issues_any_other(cert: &X509Ref, all: &[X509]) -> bool {
    let self_der = cert_der(cert);
    all.iter().any(|other| {
        let other_der = cert_der(other.as_ref());
        if self_der.is_some() && self_der == other_der {
            return false;
        }
        is_issuer_of(cert, other.as_ref())
    })
}

/// Pick a leaf when the peer certificate API did not supply one.
/// Prefer an end-entity that does not issue any other cert in the set.
fn infer_leaf_index(certs: &[X509]) -> usize {
    if certs.len() <= 1 {
        return 0;
    }

    if let Some(idx) = certs
        .iter()
        .position(|cert| !issues_any_other(cert.as_ref(), certs))
    {
        return idx;
    }

    0
}

/// Rebuild a leaf-first path: leaf → intermediate(s) → root, using subject/issuer links.
/// Unlinked leftovers (if any) are appended after the reconstructed path.
fn order_certs_leaf_first(known_leaf: Option<&X509Ref>, mut certs: Vec<X509>) -> Vec<X509> {
    if certs.len() <= 1 {
        return certs;
    }

    let leaf_idx = if let Some(leaf) = known_leaf {
        let leaf_der = cert_der(leaf);
        certs
            .iter()
            .position(|cert| cert_der(cert.as_ref()) == leaf_der)
            .unwrap_or_else(|| infer_leaf_index(&certs))
    } else {
        infer_leaf_index(&certs)
    };

    let mut ordered = Vec::with_capacity(certs.len());
    ordered.push(certs.remove(leaf_idx));

    while !certs.is_empty() {
        let current = ordered.last().expect("ordered always has the leaf");
        match find_issuer_index(current.as_ref(), &certs) {
            Some(idx) => ordered.push(certs.remove(idx)),
            None => {
                // Cannot extend the path further; keep any remaining certs after it.
                ordered.extend(certs);
                break;
            }
        }
    }

    ordered
}

/// Peer chain reconstructed into leaf-first path order, plus whether the server's
/// presented (deduplicated) order differed from the reconstructed path.
pub struct PeerChainReport {
    pub chain: Vec<X509>,
    pub sent_out_of_order: bool,
}

fn build_peer_chain_report<'a, I>(leaf: Option<&'a X509Ref>, peer_chain: I) -> PeerChainReport
where
    I: IntoIterator<Item = &'a X509Ref>,
{
    let mut unique = Vec::new();
    let mut seen = HashSet::new();

    if let Some(leaf) = leaf {
        push_unique_cert(leaf, &mut unique, &mut seen);
    }

    for cert in peer_chain {
        push_unique_cert(cert, &mut unique, &mut seen);
    }

    let wire_ders: Vec<_> = unique.iter().map(|cert| cert_der(cert.as_ref())).collect();
    let chain = order_certs_leaf_first(leaf, unique);
    let sent_out_of_order = chain
        .iter()
        .map(|cert| cert_der(cert.as_ref()))
        .ne(wire_ders);

    PeerChainReport {
        chain,
        sent_out_of_order,
    }
}

fn filter_untrusted_intermediates(chain: Vec<X509>) -> Vec<X509> {
    chain
        .into_iter()
        .enumerate()
        .filter_map(|(idx, cert)| {
            if idx == 0 || cert.issued(cert.as_ref()) == X509VerifyResult::OK {
                None
            } else {
                Some(cert)
            }
        })
        .collect()
}

/// Collect the peer chain in leaf-first path order with duplicate certificates removed,
/// reporting whether the server's presented order differed from the reconstructed path.
///
/// Order is reconstructed from issuer relationships, tiered strongest-first: signature
/// verification, then OpenSSL's `X509_check_issued` (names and key identifiers — no
/// signature check), then subject/issuer DN equality — not from the order certificates
/// appeared in the TLS Certificate message.
pub fn collect_peer_chain_report(ssl: &SslRef) -> PeerChainReport {
    let leaf = ssl.peer_certificate();

    match ssl.peer_cert_chain() {
        Some(cert_stack) => {
            build_peer_chain_report(leaf.as_ref().map(|cert| cert.as_ref()), cert_stack.iter())
        }
        None => {
            build_peer_chain_report(leaf.as_ref().map(|cert| cert.as_ref()), std::iter::empty())
        }
    }
}

/// Collect the peer chain in leaf-first path order with duplicate certificates removed.
/// See [`collect_peer_chain_report`] for ordering semantics and the out-of-order flag.
pub fn collect_peer_chain(ssl: &SslRef) -> Vec<X509> {
    collect_peer_chain_report(ssl).chain
}

/// Collect the peer certificates that should be treated as untrusted intermediates for
/// verification. This excludes the leaf and any self-signed root sent by the server.
pub fn collect_peer_untrusted_chain(ssl: &SslRef) -> Vec<X509> {
    filter_untrusted_intermediates(collect_peer_chain(ssl))
}

/// Extract certificate chain details from the SSL connection.
pub fn extract_chain_from_ssl(ssl: &SslRef) -> Vec<CertDetails> {
    collect_peer_chain(ssl)
        .iter()
        .map(|cert| x509_to_cert_details(cert.as_ref()))
        .collect()
}

/// Parse a certificate file (PEM or DER) and return ordered chain details.
pub fn extract_cert_chain_details(cert_file_content: &[u8]) -> Result<Vec<CertDetails>> {
    inspect_cert_bundle(cert_file_content).map(|(chain, _)| chain)
}

pub fn inspect_cert_bundle(cert_file_content: &[u8]) -> Result<(Vec<CertDetails>, usize)> {
    let all_certs = parse_cert_bundle(cert_file_content)?;
    let leaf_index = bundle_leaf_index(&all_certs);
    let cert_details_list = all_certs
        .iter()
        .map(|cert| x509_to_cert_details(cert))
        .collect();

    Ok((cert_details_list, leaf_index))
}

/// Parse a single PEM certificate and return its details.
pub fn extract_cert_details(cert_content: &str) -> Result<CertDetails> {
    let (cert, _) = split_cert_bundle(cert_content.as_bytes())?;
    Ok(x509_to_cert_details(&cert))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::bn::{BigNum, MsbOption};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::{X509, X509NameBuilder};

    /// Chain-only convenience over `build_peer_chain_report` for tests that don't
    /// assert on the out-of-order flag.
    fn build_peer_chain<'a, I>(leaf: Option<&'a X509Ref>, peer_chain: I) -> Vec<X509>
    where
        I: IntoIterator<Item = &'a X509Ref>,
    {
        build_peer_chain_report(leaf, peer_chain).chain
    }

    fn make_test_cert(common_name: &str, issuer_common_name: &str) -> X509 {
        make_test_cert_with_key_usage(common_name, issuer_common_name, None)
    }

    /// `key_usage`: a keyUsage extension without `keyCertSign` makes `X509_check_issued`
    /// reject the cert as an issuer, forcing callers through the DN-equality fallback.
    fn make_test_cert_with_key_usage(
        common_name: &str,
        issuer_common_name: &str,
        key_usage: Option<openssl::x509::X509Extension>,
    ) -> X509 {
        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();

        let mut subject_name = X509NameBuilder::new().unwrap();
        subject_name
            .append_entry_by_nid(Nid::COMMONNAME, common_name)
            .unwrap();
        let subject_name = subject_name.build();

        let mut issuer_name = X509NameBuilder::new().unwrap();
        issuer_name
            .append_entry_by_nid(Nid::COMMONNAME, issuer_common_name)
            .unwrap();
        let issuer_name = issuer_name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        let serial = serial.to_asn1_integer().unwrap();

        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&subject_name).unwrap();
        builder.set_issuer_name(&issuer_name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
            .unwrap();
        builder
            .set_not_after(Asn1Time::days_from_now(30).unwrap().as_ref())
            .unwrap();
        if let Some(ext) = key_usage {
            builder.append_extension(ext).unwrap();
        }
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    #[test]
    fn build_peer_chain_keeps_leaf_once_when_peer_chain_includes_it() {
        let leaf = make_test_cert("leaf.example.com", "Test Intermediate");
        let intermediate = make_test_cert("Test Intermediate", "Test Root");

        let chain = build_peer_chain(Some(leaf.as_ref()), [leaf.as_ref(), intermediate.as_ref()]);

        let common_names: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(common_names, vec!["leaf.example.com", "Test Intermediate"]);
    }

    #[test]
    fn build_peer_chain_deduplicates_repeated_intermediates() {
        let leaf = make_test_cert("leaf.example.com", "Test Intermediate");
        let intermediate = make_test_cert("Test Intermediate", "Test Root");

        let chain = build_peer_chain(
            Some(leaf.as_ref()),
            [leaf.as_ref(), intermediate.as_ref(), intermediate.as_ref()],
        );

        let common_names: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(common_names, vec!["leaf.example.com", "Test Intermediate"]);
    }

    #[test]
    fn build_peer_chain_returns_leaf_when_no_peer_stack_is_present() {
        let leaf = make_test_cert("leaf.example.com", "Test Intermediate");

        let chain = build_peer_chain(Some(leaf.as_ref()), std::iter::empty());

        let common_names: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(common_names, vec!["leaf.example.com"]);
    }

    #[test]
    fn x509_to_cert_details_extracts_extended_metadata() {
        let cert = make_test_cert("leaf.example.com", "Test Intermediate");

        let details = x509_to_cert_details(cert.as_ref());

        assert_eq!(details.common_name, "leaf.example.com");
        assert_eq!(details.issuer, "Test Intermediate");
        assert_eq!(details.public_key_bits, 2048);
        assert_eq!(details.signature_algorithm, "sha256WithRSAEncryption");
        assert!(!details.serial_number.is_empty());
        assert_ne!(details.serial_number, "Unknown");
        assert!(details.sha1_fingerprint.contains(':'));
        assert!(details.sha256_fingerprint.contains(':'));
    }

    #[test]
    fn peer_untrusted_chain_excludes_self_signed_root() {
        let leaf = make_test_cert("leaf.example.com", "Test Intermediate");
        let intermediate = make_test_cert("Test Intermediate", "Test Root");
        let root = make_test_cert("Test Root", "Test Root");

        let chain = build_peer_chain(
            Some(leaf.as_ref()),
            [leaf.as_ref(), intermediate.as_ref(), root.as_ref()],
        );
        let untrusted = filter_untrusted_intermediates(chain);

        let common_names: Vec<_> = untrusted
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(common_names, vec!["Test Intermediate"]);
    }

    #[test]
    fn extract_cert_chain_details_preserves_pem_file_order() {
        let root = make_test_cert("Test Root", "Test Root");
        let intermediate = make_test_cert("Test Intermediate", "Test Root");
        let leaf = make_test_cert("leaf.example.com", "Test Intermediate");

        let mut bundle = Vec::new();
        bundle.extend(root.to_pem().unwrap());
        bundle.extend(intermediate.to_pem().unwrap());
        bundle.extend(leaf.to_pem().unwrap());

        let common_names: Vec<_> = extract_cert_chain_details(&bundle)
            .unwrap()
            .into_iter()
            .map(|cert| cert.common_name)
            .collect();

        assert_eq!(
            common_names,
            vec![
                "Test Root".to_string(),
                "Test Intermediate".to_string(),
                "leaf.example.com".to_string()
            ]
        );
    }

    /// Build a real signed hierarchy so `X509::issued()` relationships hold.
    ///
    /// `make_test_cert` only sets issuer *names* and self-signs each cert, so it cannot
    /// exercise path-building by signature. These certs form leaf ← intermediate ← root.
    fn make_signed_chain() -> (X509, X509, X509) {
        fn build_cert(
            subject_cn: &str,
            issuer_cn: &str,
            subject_key: &openssl::pkey::PKey<openssl::pkey::Private>,
            issuer_key: &openssl::pkey::PKey<openssl::pkey::Private>,
            is_ca: bool,
        ) -> X509 {
            let mut subject_name = X509NameBuilder::new().unwrap();
            subject_name
                .append_entry_by_nid(Nid::COMMONNAME, subject_cn)
                .unwrap();
            let subject_name = subject_name.build();

            let mut issuer_name = X509NameBuilder::new().unwrap();
            issuer_name
                .append_entry_by_nid(Nid::COMMONNAME, issuer_cn)
                .unwrap();
            let issuer_name = issuer_name.build();

            let mut serial = BigNum::new().unwrap();
            serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
            let serial = serial.to_asn1_integer().unwrap();

            let mut builder = openssl::x509::X509Builder::new().unwrap();
            builder.set_version(2).unwrap();
            builder.set_serial_number(&serial).unwrap();
            builder.set_subject_name(&subject_name).unwrap();
            builder.set_issuer_name(&issuer_name).unwrap();
            builder.set_pubkey(subject_key).unwrap();
            builder
                .set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
                .unwrap();
            builder
                .set_not_after(Asn1Time::days_from_now(30).unwrap().as_ref())
                .unwrap();
            if is_ca {
                builder
                    .append_extension(
                        openssl::x509::extension::BasicConstraints::new()
                            .critical()
                            .ca()
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
            }
            builder.sign(issuer_key, MessageDigest::sha256()).unwrap();
            builder.build()
        }

        let root_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let int_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let leaf_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();

        let root = build_cert("Test Root", "Test Root", &root_key, &root_key, true);
        let intermediate = build_cert("Test Intermediate", "Test Root", &int_key, &root_key, true);
        let leaf = build_cert(
            "leaf.example.com",
            "Test Intermediate",
            &leaf_key,
            &int_key,
            false,
        );
        (leaf, intermediate, root)
    }

    #[test]
    fn build_peer_chain_orders_scrambled_intermediates_leaf_first_path() {
        let (leaf, intermediate, root) = make_signed_chain();

        // Peer stack: leaf, root, intermediate (invalid path order after the leaf).
        let chain = build_peer_chain(
            Some(leaf.as_ref()),
            [leaf.as_ref(), root.as_ref(), intermediate.as_ref()],
        );

        let common_names: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(
            common_names,
            vec![
                "leaf.example.com".to_string(),
                "Test Intermediate".to_string(),
                "Test Root".to_string()
            ],
            "scrambled peer stack was not rebuilt into a leaf-first issuer path; got {common_names:?}"
        );
    }

    #[test]
    fn build_peer_chain_orders_root_first_peer_stack_into_leaf_first_path() {
        let (leaf, intermediate, root) = make_signed_chain();

        let chain = build_peer_chain(
            Some(leaf.as_ref()),
            [root.as_ref(), intermediate.as_ref(), leaf.as_ref()],
        );

        let common_names: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(
            common_names,
            vec![
                "leaf.example.com".to_string(),
                "Test Intermediate".to_string(),
                "Test Root".to_string()
            ],
            "root-first peer stack was not rebuilt into leaf-first path; got {common_names:?}"
        );
    }

    /// Name-only certs (issuer DN set, but not actually signed by issuer) still order by
    /// subject/issuer DN match — the common real-world presentation case.
    ///
    /// The intermediate carries keyUsage WITHOUT keyCertSign so `X509_check_issued`
    /// rejects it as an issuer: only the subject/issuer DN fallback can link the leaf,
    /// guaranteeing this test actually exercises that branch.
    #[test]
    fn build_peer_chain_orders_by_subject_issuer_dn_without_signature_link() {
        let leaf = make_test_cert("leaf.example.com", "Test Intermediate");
        let intermediate = make_test_cert_with_key_usage(
            "Test Intermediate",
            "Test Root",
            Some(
                openssl::x509::extension::KeyUsage::new()
                    .digital_signature()
                    .build()
                    .unwrap(),
            ),
        );
        let root = make_test_cert("Test Root", "Test Root");

        let chain = build_peer_chain(
            Some(leaf.as_ref()),
            [root.as_ref(), intermediate.as_ref(), leaf.as_ref()],
        );

        let common_names: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(
            common_names,
            vec![
                "leaf.example.com".to_string(),
                "Test Intermediate".to_string(),
                "Test Root".to_string()
            ]
        );
    }

    /// A cert with the right subject DN but the wrong key (stale/rolled-over CA left in
    /// the bundle) must lose to the candidate whose key actually verifies the signature,
    /// regardless of wire position.
    #[test]
    fn build_peer_chain_prefers_signature_verified_issuer_over_same_name_impostor() {
        let (leaf, intermediate, root) = make_signed_chain();
        // Same subject DN as the real intermediate, different unrelated key, no AKID/SKID.
        let impostor = make_test_cert("Test Intermediate", "Test Root");

        let chain = build_peer_chain(
            Some(leaf.as_ref()),
            [
                leaf.as_ref(),
                impostor.as_ref(),
                intermediate.as_ref(),
                root.as_ref(),
            ],
        );

        let real_intermediate_fp = x509_to_cert_details(intermediate.as_ref()).sha256_fingerprint;
        let fingerprints: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).sha256_fingerprint)
            .collect();

        assert_eq!(chain.len(), 4);
        assert_eq!(
            fingerprints[1], real_intermediate_fp,
            "wire-first same-DN impostor was chosen over the signature-verified issuer"
        );
    }

    #[test]
    fn build_peer_chain_report_flags_out_of_order_wire_stack() {
        let (leaf, intermediate, root) = make_signed_chain();

        let report = build_peer_chain_report(
            Some(leaf.as_ref()),
            [leaf.as_ref(), root.as_ref(), intermediate.as_ref()],
        );

        assert!(
            report.sent_out_of_order,
            "scrambled wire order must set sent_out_of_order"
        );
    }

    #[test]
    fn build_peer_chain_report_clear_for_path_ordered_wire_stack() {
        let (leaf, intermediate, root) = make_signed_chain();

        let report = build_peer_chain_report(
            Some(leaf.as_ref()),
            [leaf.as_ref(), intermediate.as_ref(), root.as_ref()],
        );
        assert!(!report.sent_out_of_order);

        // Deduplicating a repeated cert is not a reordering.
        let report = build_peer_chain_report(
            Some(leaf.as_ref()),
            [
                leaf.as_ref(),
                leaf.as_ref(),
                intermediate.as_ref(),
                root.as_ref(),
            ],
        );
        assert!(
            !report.sent_out_of_order,
            "dedup of a repeated leaf must not count as reordering"
        );
    }

    #[test]
    fn build_peer_chain_infers_leaf_when_peer_certificate_missing() {
        let (leaf, intermediate, root) = make_signed_chain();

        let chain = build_peer_chain(None, [root.as_ref(), intermediate.as_ref(), leaf.as_ref()]);

        let common_names: Vec<_> = chain
            .iter()
            .map(|cert| x509_to_cert_details(cert.as_ref()).common_name)
            .collect();

        assert_eq!(
            common_names,
            vec![
                "leaf.example.com".to_string(),
                "Test Intermediate".to_string(),
                "Test Root".to_string()
            ]
        );
    }
    /// Self-signed certificate over an arbitrary key. `digest` is
    /// `MessageDigest::null()` for keys that sign without a pre-hash (EdDSA, PQ).
    fn self_signed_for_key(key: &PKey<openssl::pkey::Private>, digest: MessageDigest) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "key.example.com")
            .unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
            .unwrap();
        builder
            .set_not_after(Asn1Time::days_from_now(30).unwrap().as_ref())
            .unwrap();
        builder.sign(key, digest).unwrap();
        builder.build()
    }

    /// Generate a key for an algorithm the openssl crate has no named constructor
    /// for, by resolving its OID to a NID and running EVP keygen.
    fn generate_key_by_oid(oid: &str) -> PKey<openssl::pkey::Private> {
        let nid = openssl::asn1::Asn1Object::from_str(oid).unwrap().nid();
        let mut ctx =
            openssl::pkey_ctx::PkeyCtx::new_id(openssl::pkey::Id::from_raw(nid.as_raw())).unwrap();
        ctx.keygen_init().unwrap();
        ctx.keygen().unwrap()
    }

    #[test]
    fn public_key_algorithm_rsa() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let details = x509_to_cert_details(&self_signed_for_key(&key, MessageDigest::sha256()));
        assert_eq!(details.public_key_algorithm, "RSA");
        assert_eq!(details.public_key_bits, 2048);
    }

    #[test]
    fn public_key_algorithm_ec() {
        let group = openssl::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
        let details = x509_to_cert_details(&self_signed_for_key(&key, MessageDigest::sha256()));
        assert_eq!(details.public_key_algorithm, "EC");
        assert_eq!(details.public_key_bits, 256);
    }

    fn ec_key(curve: Nid) -> PKey<openssl::pkey::Private> {
        let group = openssl::ec::EcGroup::from_curve_name(curve).unwrap();
        PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap()
    }

    /// EPV-SPEC-002 V-2.
    #[test]
    fn public_key_curve_names_the_nist_curves() {
        for (nid, expected) in [
            (Nid::X9_62_PRIME256V1, "P-256"),
            (Nid::SECP384R1, "P-384"),
            (Nid::SECP521R1, "P-521"),
        ] {
            let key = ec_key(nid);
            let details = x509_to_cert_details(&self_signed_for_key(&key, MessageDigest::sha256()));
            assert_eq!(details.public_key_algorithm, "EC");
            assert_eq!(
                details.public_key_curve.as_deref(),
                Some(expected),
                "{expected}"
            );
        }
    }

    #[test]
    fn public_key_curve_uses_the_openssl_short_name_for_other_curves() {
        let key = ec_key(Nid::BRAINPOOL_P384R1);
        let details = x509_to_cert_details(&self_signed_for_key(&key, MessageDigest::sha384()));
        assert_eq!(details.public_key_curve.as_deref(), Some("brainpoolP384r1"));
    }

    #[test]
    fn public_key_curve_is_none_for_non_ec_keys() {
        let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let details = x509_to_cert_details(&self_signed_for_key(&rsa, MessageDigest::sha256()));
        assert_eq!(details.public_key_curve, None);

        let ed = PKey::generate_ed25519().unwrap();
        let details = x509_to_cert_details(&self_signed_for_key(&ed, MessageDigest::null()));
        assert_eq!(details.public_key_algorithm, "Ed25519");
        assert_eq!(details.public_key_curve, None);

        let ml_dsa = generate_key_by_oid("2.16.840.1.101.3.4.3.18");
        let details = x509_to_cert_details(&self_signed_for_key(&ml_dsa, MessageDigest::null()));
        assert_eq!(details.public_key_curve, None);
    }

    #[test]
    fn public_key_algorithm_ed25519() {
        let key = PKey::generate_ed25519().unwrap();
        let details = x509_to_cert_details(&self_signed_for_key(&key, MessageDigest::null()));
        assert_eq!(details.public_key_algorithm, "Ed25519");
    }

    #[test]
    fn public_key_algorithm_ml_dsa_65() {
        let key = generate_key_by_oid("2.16.840.1.101.3.4.3.18");
        let details = x509_to_cert_details(&self_signed_for_key(&key, MessageDigest::null()));
        assert_eq!(details.public_key_algorithm, "ML-DSA-65");
    }

    #[test]
    fn public_key_algorithm_slh_dsa_sha2_128f() {
        let key = generate_key_by_oid("2.16.840.1.101.3.4.3.21");
        let details = x509_to_cert_details(&self_signed_for_key(&key, MessageDigest::null()));
        assert_eq!(details.public_key_algorithm, "SLH-DSA-SHA2-128f");
    }

    #[test]
    fn spki_algorithm_oid_names() {
        let cases = [
            ("1.2.840.113549.1.1.1", "RSA"),
            ("1.2.840.113549.1.1.10", "RSA-PSS"),
            ("1.2.840.10045.2.1", "EC"),
            ("1.3.101.112", "Ed25519"),
            ("1.3.101.113", "Ed448"),
            ("1.2.840.10040.4.1", "DSA"),
            ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
            ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
            ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
            ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s"),
            ("2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f"),
            ("2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s"),
            ("2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f"),
            ("2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s"),
            ("2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f"),
            ("2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s"),
            ("2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f"),
            ("2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s"),
            ("2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f"),
            ("2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s"),
            ("2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f"),
            // Not in the table: OpenSSL's short name for the OID.
            ("1.3.101.110", "X25519"),
            // Unregistered OID.
            ("1.2.3.4.5.6", "Unknown"),
        ];
        for (oid, expected) in cases {
            assert_eq!(public_key_algorithm_from_oid(oid), expected, "oid {oid}");
        }
    }

    #[test]
    fn spki_oid_is_read_from_certificate_der() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let der = self_signed_for_key(&key, MessageDigest::sha256())
            .to_der()
            .unwrap();
        assert_eq!(
            spki_algorithm_oid(&der).as_deref(),
            Some("1.2.840.113549.1.1.1")
        );
        assert_eq!(spki_algorithm_oid(&der[..10]), None);
        assert_eq!(spki_algorithm_oid(&[]), None);
    }

    // Preserve key identity across issuance so renewed certificates do not falsely mismatch (Jared GO, review #17).
    #[test]
    fn spki_sha256_matches_same_key_across_certificates() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let other = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let pem_a = self_signed_for_key(&key, MessageDigest::sha256())
            .to_pem()
            .unwrap();
        let der_b = self_signed_for_key(&key, MessageDigest::sha256())
            .to_der()
            .unwrap();
        let pem_c = self_signed_for_key(&other, MessageDigest::sha256())
            .to_pem()
            .unwrap();

        let fp_a = spki_sha256_from_cert_bytes(&pem_a).unwrap();
        let fp_b = spki_sha256_from_cert_bytes(&der_b).unwrap();
        let fp_c = spki_sha256_from_cert_bytes(&pem_c).unwrap();
        assert_eq!(fp_a, fp_b);
        assert_ne!(fp_a, fp_c);
        assert_eq!(fp_a.split(':').count(), 32);
    }
}
