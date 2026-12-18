use anyhow::{Context, Result, anyhow};
use openssl::asn1::Asn1Object;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509Name, X509NameBuilder, X509Req, X509ReqBuilder};
use std::fs;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub(crate) struct RequestConfig {
    pub subject_fields: Vec<(String, String)>,
    pub san_fields: Vec<(String, String)>,
}

/// Generate an encrypted private key.
pub fn generate_private_key(key_file: &str, password: &str) -> Result<()> {
    let (_, encrypted_key) = new_key(password)?;
    crate::write_new_artifact(key_file, &encrypted_key)
}

fn new_key(password: &str) -> Result<(PKey<openssl::pkey::Private>, Vec<u8>)> {
    let rsa = Rsa::generate(2048).context("Failed to generate RSA key")?;
    let pkey = PKey::from_rsa(rsa).context("Failed to create PKey from RSA")?;

    let cipher = Cipher::aes_256_cbc();
    let encrypted_key = pkey
        .private_key_to_pem_pkcs8_passphrase(cipher, password.as_bytes())
        .context("Failed to encrypt private key")?;
    Ok((pkey, encrypted_key))
}

/// Generate a CSR from an OpenSSL config file and an existing private key.
pub fn generate_csr(
    conf_file: &str,
    key_file: &str,
    csr_file: &str,
    key_password: Option<&str>,
) -> Result<()> {
    let key_pem = fs::read(key_file).context("Failed to read key file")?;
    let pkey = load_private_key(&key_pem, key_password)?;
    let csr_pem = signed_request(conf_file, &pkey)?;
    crate::write_new_artifact(csr_file, &csr_pem)
}

fn signed_request(conf_file: &str, pkey: &PKey<openssl::pkey::Private>) -> Result<Vec<u8>> {
    let mut builder = X509ReqBuilder::new().context("Failed to create X509ReqBuilder")?;
    builder
        .set_pubkey(pkey)
        .context("Failed to set pubkey in CSR")?;

    let text = fs::read_to_string(conf_file).context("Failed to read openssl.conf")?;
    let request_config = crate::config::request_config(&text)?;
    let subject_name = build_subject_name(&request_config.subject_fields)?;
    builder
        .set_subject_name(&subject_name)
        .context("Failed to set subject name")?;

    add_san_extension(&mut builder, &request_config.san_fields)?;

    builder
        .sign(pkey, openssl::hash::MessageDigest::sha256())
        .context("Failed to sign CSR")?;

    builder
        .build()
        .to_pem()
        .context("Failed to generate CSR PEM")
}

/// Generate a private key and CSR from an OpenSSL config file.
pub fn generate_key_and_csr(
    conf_file: &str,
    key_file: &str,
    csr_file: &str,
    password: &str,
) -> Result<()> {
    if crate::new_artifact_path(key_file)? == crate::new_artifact_path(csr_file)? {
        anyhow::bail!("The key and CSR require different output files");
    }
    let (pkey, encrypted_key) = new_key(password)?;
    let csr_pem = signed_request(conf_file, &pkey)?;
    crate::write_new_artifact(key_file, &encrypted_key)?;
    crate::write_new_artifact(csr_file, &csr_pem)
        .with_context(|| format!("Key created at {key_file}, but CSR creation failed"))
}

pub fn validated_submission(input: &str) -> Result<(String, String, String)> {
    let pem = input.trim();
    let body = ["CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"]
        .into_iter()
        .find_map(|label| {
            pem.strip_prefix(&format!("-----BEGIN {label}-----"))?
                .strip_suffix(&format!("-----END {label}-----"))
        })
        .context("Expected exactly one PEM certificate request")?;
    if body.contains("-----") {
        anyhow::bail!("Expected only one CSR, not a PEM bundle");
    }
    let request = X509Req::from_pem(pem.as_bytes()).context("Invalid PEM certificate request")?;
    let key = request.public_key()?;
    if !request.verify(&key)? {
        anyhow::bail!("Invalid CSR signature");
    }
    let canonical = String::from_utf8(request.to_pem()?)?;
    let encoded = canonical
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    if !body
        .split_whitespace()
        .flat_map(str::chars)
        .eq(encoded.chars())
    {
        anyhow::bail!("Unexpected data inside CSR");
    }
    Ok((
        canonical,
        common_name(&request),
        crate::x509_utils::spki_sha256_hex(&key)?,
    ))
}

/// Extract CN and SANs from a CSR file (PEM or DER).
pub fn extract_csr_details(csr_file: &str) -> Result<(String, Vec<String>)> {
    let input_bytes = fs::read(csr_file).context("Failed to read CSR file")?;
    extract_csr_details_from_bytes(&input_bytes)
}

fn parse_csr(input_bytes: &[u8]) -> Result<X509Req> {
    X509Req::from_pem(input_bytes)
        .or_else(|_| X509Req::from_der(input_bytes))
        .context("Failed to parse CSR")
}

/// SHA-256 SPKI fingerprint of a CSR in PEM or DER bytes.
pub fn spki_sha256_from_csr_bytes(input_bytes: &[u8]) -> Result<String> {
    let req = parse_csr(input_bytes)?;
    let pkey = req.public_key().context("Failed to read CSR public key")?;
    crate::x509_utils::spki_sha256_hex(&pkey)
}

/// Re-emit a CSR as PEM text, whatever encoding it arrived in.
///
/// Exists so the desktop app can offer "copy this request" against a CSR that
/// was loaded from a DER file or pasted without its armour — the operator needs
/// something they can hand to a CA, not the bytes they happened to supply.
pub fn csr_to_pem_text(input_bytes: &[u8]) -> Result<String> {
    pem_text(&parse_csr(input_bytes)?)
}

fn pem_text(req: &X509Req) -> Result<String> {
    let pem = req.to_pem().context("Failed to re-encode the CSR as PEM")?;
    String::from_utf8(pem).context("CSR PEM was not valid UTF-8")
}

/// Extract CN and SANs from CSR bytes already in hand.
///
/// Split out from [`extract_csr_details`] so a request pasted into the desktop
/// app takes the same parsing path as one read from disk — two parsers would be
/// two sets of behaviour to keep in agreement.
pub fn extract_csr_details_from_bytes(input_bytes: &[u8]) -> Result<(String, Vec<String>)> {
    let (name, sans, _) = csr_details(&parse_csr(input_bytes)?)?;
    Ok((name, sans))
}

pub fn csr_details_and_pem(input_bytes: &[u8]) -> Result<(String, Vec<String>, String)> {
    let request = parse_csr(input_bytes)?;
    let (name, sans, _) = csr_details(&request)?;
    Ok((name, sans, pem_text(&request)?))
}

pub fn csr_details_and_spki(input_bytes: &[u8]) -> Result<(String, Vec<String>, String)> {
    let (name, sans, key) = csr_details(&parse_csr(input_bytes)?)?;
    Ok((name, sans, crate::x509_utils::spki_sha256_hex(&key)?))
}

fn common_name(req: &X509Req) -> String {
    req.subject_name()
        .entries()
        .find(|entry| entry.object().nid() == Nid::COMMONNAME)
        .and_then(|entry| entry.data().as_utf8().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "N/A".to_string())
}

fn csr_details(req: &X509Req) -> Result<(String, Vec<String>, PKey<Public>)> {
    let cn = common_name(req);
    let mut san_list = Vec::new();

    // Use a temporary certificate to extract SANs via high-level API
    let mut temp_builder = X509::builder()?;
    temp_builder.set_subject_name(req.subject_name())?;
    let pkey = req.public_key()?;
    temp_builder.set_pubkey(&pkey)?;
    if let Ok(extensions) = req.extensions() {
        for ext in extensions {
            let _ = temp_builder.append_extension(ext);
        }
    }
    let temp_cert = temp_builder.build();
    if let Some(sans) = temp_cert.subject_alt_names() {
        for n in sans {
            if let Some(dns) = n.dnsname() {
                san_list.push(format!("DNS: {}", dns));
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
                san_list.push(format!("IP: {}", addr));
            } else if let Some(email) = n.email() {
                san_list.push(format!("Email: {}", email));
            } else if let Some(uri) = n.uri() {
                san_list.push(format!("URI: {}", uri));
            }
        }
    }

    Ok((cn, san_list, pkey))
}

fn load_private_key(
    key_pem: &[u8],
    key_password: Option<&str>,
) -> Result<PKey<openssl::pkey::Private>> {
    load_private_key_with_message(
        key_pem,
        key_password,
        "Private key is encrypted or unreadable; a password is required to generate the CSR",
    )
}

/// Load a PEM private key, encrypted or not, without ever prompting.
///
/// `PKey::private_key_from_pem` installs OpenSSL's *default* passphrase
/// callback, which prompts on the terminal and reads stdin. Reaching that is a
/// bug in every context this library runs in: it silently drains piped stdin
/// for CLI callers, and a GUI has no terminal to answer it. Supplying an
/// explicit zero-length callback keeps the "try unencrypted first" behavior
/// while guaranteeing the prompt is never reached — the callback is not invoked
/// at all for an unencrypted key, and returns an empty passphrase (failing
/// cleanly) for an encrypted one.
pub(crate) fn load_private_key_with_message(
    key_pem: &[u8],
    key_password: Option<&str>,
    missing_password_message: &'static str,
) -> Result<PKey<openssl::pkey::Private>> {
    if let Ok(key) = PKey::private_key_from_pem_callback(key_pem, |_| Ok(0)) {
        return Ok(key);
    }

    let password = key_password
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!(missing_password_message))?;

    PKey::private_key_from_pem_passphrase(key_pem, password.as_bytes())
        .context("Failed to decrypt private key")
}

fn build_subject_name(subject_fields: &[(String, String)]) -> Result<X509Name> {
    let mut name_builder = X509NameBuilder::new()?;
    for (name, value) in subject_fields {
        let nid = match name.as_str() {
            "C" | "countryName" => Nid::COUNTRYNAME,
            "ST" | "stateOrProvinceName" => Nid::STATEORPROVINCENAME,
            "L" | "localityName" => Nid::LOCALITYNAME,
            "O" | "organizationName" => Nid::ORGANIZATIONNAME,
            "OU" | "organizationalUnitName" => Nid::ORGANIZATIONALUNITNAME,
            "CN" | "commonName" => Nid::COMMONNAME,
            "emailAddress" => Nid::PKCS9_EMAILADDRESS,
            other => Asn1Object::from_str(other)
                .map(|obj| obj.nid())
                .unwrap_or(Nid::UNDEF),
        };
        if nid == Nid::UNDEF {
            anyhow::bail!("Unsupported subject attribute: {name}");
        }
        name_builder.append_entry_by_nid(nid, value)?;
    }

    Ok(name_builder.build())
}

fn add_san_extension(builder: &mut X509ReqBuilder, san_fields: &[(String, String)]) -> Result<()> {
    if san_fields.is_empty() {
        return Ok(());
    }

    let mut san_builder = SubjectAlternativeName::new();

    for (name, value) in san_fields {
        match name
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "dns" => san_builder.dns(value),
            "ip" => san_builder.ip(value),
            "email" => san_builder.email(value),
            "uri" => san_builder.uri(value),
            _ => anyhow::bail!("Unsupported SAN type for CSR generation: {name}"),
        };
    }

    let ctx = builder.x509v3_context(None);
    let extension = san_builder
        .build(&ctx)
        .context("Failed to create SAN extension")?;
    let mut stack = Stack::new()?;
    stack.push(extension)?;
    builder
        .add_extensions(&stack)
        .context("Failed to add SAN extension to CSR")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ssl-toolbox-key-csr-{label}-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_config(path: &Path) {
        fs::write(
            path,
            r#"[req_distinguished_name]
C = US
ST = Texas
L = Austin
O = SSL Toolbox
OU = Platform
CN = svc.example.test
emailAddress = certs@example.test

[alt_names]
DNS.1 = svc.example.test
DNS.2 = api.example.test
"#,
        )
        .expect("write config");
    }

    #[test]
    fn generates_csr_from_existing_encrypted_key() {
        let dir = temp_dir("encrypted");
        let conf = dir.join("openssl.cnf");
        let key = dir.join("server.key");
        let csr = dir.join("server.csr");
        write_config(&conf);

        generate_private_key(key.to_str().unwrap(), "changeit").expect("generate key");
        generate_csr(
            conf.to_str().unwrap(),
            key.to_str().unwrap(),
            csr.to_str().unwrap(),
            Some("changeit"),
        )
        .expect("generate csr");

        let (cn, sans) = extract_csr_details(csr.to_str().unwrap()).expect("extract csr");
        assert_eq!(cn, "svc.example.test");
        assert_eq!(sans.len(), 2);

        let csr_bytes = fs::read(&csr).expect("read csr bytes");
        let csr_spki = spki_sha256_from_csr_bytes(&csr_bytes).expect("csr spki");
        assert_eq!(csr_spki.split(':').count(), 32);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_encrypted_key_without_password() {
        let dir = temp_dir("missing-password");
        let conf = dir.join("openssl.cnf");
        let key = dir.join("server.key");
        let csr = dir.join("server.csr");
        write_config(&conf);

        generate_private_key(key.to_str().unwrap(), "changeit").expect("generate key");
        let error = generate_csr(
            conf.to_str().unwrap(),
            key.to_str().unwrap(),
            csr.to_str().unwrap(),
            None,
        )
        .expect_err("missing password should fail");

        assert!(error.to_string().contains("password is required"));

        let _ = fs::remove_dir_all(dir);
    }
}
