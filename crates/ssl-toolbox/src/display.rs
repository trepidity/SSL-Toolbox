use std::fmt::Write as _;

use crossterm::style::Stylize;
use ssl_toolbox_core::{
    CertDetails, CertValidation, ConfigSummary, LdapConfigCheckResult, PfxDetails,
    PrivateKeySummary, TlsCheckResult,
};

#[derive(Clone, Copy, Eq, PartialEq)]
enum ChainDirection {
    LeafFirst,
    RootFirst,
    Unknown,
}

fn is_self_signed(details: &CertDetails) -> bool {
    details.common_name == details.issuer
}

fn detect_chain_direction(cert_chain: &[CertDetails]) -> ChainDirection {
    if cert_chain.len() < 2 {
        return ChainDirection::Unknown;
    }

    let leaf_first = cert_chain
        .windows(2)
        .all(|pair| pair[0].issuer == pair[1].common_name);
    let root_first = cert_chain
        .windows(2)
        .all(|pair| pair[1].issuer == pair[0].common_name);

    match (leaf_first, root_first) {
        (true, false) => ChainDirection::LeafFirst,
        (false, true) => ChainDirection::RootFirst,
        _ => {
            let first_self_signed = is_self_signed(&cert_chain[0]);
            let last_self_signed = is_self_signed(cert_chain.last().unwrap());

            if first_self_signed && !last_self_signed {
                ChainDirection::RootFirst
            } else if last_self_signed && !first_self_signed {
                ChainDirection::LeafFirst
            } else {
                ChainDirection::Unknown
            }
        }
    }
}

fn certificate_label(cert_chain: &[CertDetails], idx: usize) -> &'static str {
    if cert_chain.len() == 1 {
        return "Certificate";
    }

    match detect_chain_direction(cert_chain) {
        ChainDirection::LeafFirst => {
            if idx == 0 {
                "Leaf Certificate"
            } else if idx == cert_chain.len() - 1 {
                "Root / Top of Chain"
            } else {
                "Intermediate Certificate"
            }
        }
        ChainDirection::RootFirst => {
            if idx == 0 {
                "Root / Top of Chain"
            } else if idx == cert_chain.len() - 1 {
                "Leaf Certificate"
            } else {
                "Intermediate Certificate"
            }
        }
        ChainDirection::Unknown => "Certificate",
    }
}

fn write_cert_detail_lines(output: &mut String, prefix: &str, details: &CertDetails) {
    writeln!(output, "{prefix}  CommonName: {}", details.common_name).unwrap();
    writeln!(output, "{prefix}  Issuer: {}", details.issuer).unwrap();
    writeln!(output, "{prefix}  Serial Number: {}", details.serial_number).unwrap();
    writeln!(
        output,
        "{prefix}  Signature Algorithm: {}",
        details.signature_algorithm
    )
    .unwrap();
    writeln!(
        output,
        "{prefix}  Public Key Bits: {}",
        details.public_key_bits
    )
    .unwrap();
    writeln!(output, "{prefix}  Valid From: {}", details.not_before).unwrap();
    writeln!(output, "{prefix}  Valid Until: {}", details.not_after).unwrap();
    writeln!(
        output,
        "{prefix}  SHA1 Fingerprint: {}",
        details.sha1_fingerprint
    )
    .unwrap();
    writeln!(
        output,
        "{prefix}  SHA256 Fingerprint: {}",
        details.sha256_fingerprint
    )
    .unwrap();
}

fn write_sans_lines(output: &mut String, prefix: &str, sans: &[String], show_none: bool) {
    if sans.is_empty() {
        if show_none {
            writeln!(output, "{prefix}  SANs: None").unwrap();
        }
        return;
    }

    writeln!(output, "{prefix}  SANs:").unwrap();
    for san in sans {
        writeln!(output, "{prefix}    • {}", san).unwrap();
    }
}

fn write_private_key_summary(output: &mut String, summary: &PrivateKeySummary) {
    writeln!(
        output,
        "┌─ Private Key ────────────────────────────────────────────────"
    )
    .unwrap();
    writeln!(
        output,
        "│  Present:              {}",
        if summary.present { "Yes" } else { "No" }
    )
    .unwrap();
    if summary.present {
        writeln!(output, "│  Key Algorithm:        {}", summary.algorithm).unwrap();
        writeln!(
            output,
            "│  Key Size:             {} bits",
            summary.key_size_bits
        )
        .unwrap();
        writeln!(output, "│  Security Bits:        {}", summary.security_bits).unwrap();
        writeln!(
            output,
            "│  Matches Leaf Cert:    {}",
            if summary.matches_leaf_certificate {
                "Yes"
            } else {
                "No"
            }
        )
        .unwrap();
    }
    writeln!(
        output,
        "└────────────────────────────────────────────────────────────────\n"
    )
    .unwrap();
}

pub fn render_cert_details_list(cert_chain: &[CertDetails], title: &str) -> String {
    let mut output = String::new();

    if cert_chain.len() == 1 {
        writeln!(
            &mut output,
            "\n╔═══════════════════════════════════════════════════════════════╗"
        )
        .unwrap();
        writeln!(&mut output, "║  {:^59}  ║", title).unwrap();
        writeln!(
            &mut output,
            "╚═══════════════════════════════════════════════════════════════╝\n"
        )
        .unwrap();

        let details = &cert_chain[0];
        write_cert_detail_lines(&mut output, "", details);
        write_sans_lines(&mut output, "", &details.sans, true);
        writeln!(&mut output).unwrap();
    } else {
        writeln!(
            &mut output,
            "\n╔═══════════════════════════════════════════════════════════════╗"
        )
        .unwrap();
        writeln!(
            &mut output,
            "║  {:^59}  ║",
            format!("{} ({} certs)", title, cert_chain.len())
        )
        .unwrap();
        writeln!(
            &mut output,
            "╚═══════════════════════════════════════════════════════════════╝\n"
        )
        .unwrap();

        for (idx, details) in cert_chain.iter().enumerate() {
            writeln!(
                &mut output,
                "┌─ Certificate #{} - {} ─────────────────────────",
                idx + 1,
                certificate_label(cert_chain, idx)
            )
            .unwrap();
            write_cert_detail_lines(&mut output, "│", details);
            write_sans_lines(&mut output, "│", &details.sans, false);
            writeln!(
                &mut output,
                "└────────────────────────────────────────────────────────────────\n"
            )
            .unwrap();
        }
    }

    output
}

pub fn render_pfx_details(details: &PfxDetails, title: &str) -> String {
    let mut output = String::new();

    writeln!(
        &mut output,
        "\n╔═══════════════════════════════════════════════════════════════╗"
    )
    .unwrap();
    writeln!(
        &mut output,
        "║  {:^59}  ║",
        format!("{} ({} certs)", title, details.cert_chain.len())
    )
    .unwrap();
    writeln!(
        &mut output,
        "╚═══════════════════════════════════════════════════════════════╝\n"
    )
    .unwrap();

    write_private_key_summary(&mut output, &details.private_key);

    if details.cert_chain.len() == 1 {
        let cert = &details.cert_chain[0];
        write_cert_detail_lines(&mut output, "", cert);
        write_sans_lines(&mut output, "", &cert.sans, true);
        writeln!(&mut output).unwrap();
        return output;
    }

    for (idx, cert) in details.cert_chain.iter().enumerate() {
        writeln!(
            &mut output,
            "┌─ Certificate #{} - {} ─────────────────────────",
            idx + 1,
            certificate_label(&details.cert_chain, idx)
        )
        .unwrap();
        write_cert_detail_lines(&mut output, "│", cert);
        write_sans_lines(&mut output, "│", &cert.sans, true);
        writeln!(
            &mut output,
            "└────────────────────────────────────────────────────────────────\n"
        )
        .unwrap();
    }

    output
}

pub fn render_tls_check_result(result: &TlsCheckResult, label: &str) -> String {
    let mut output = String::new();

    writeln!(
        &mut output,
        "\n╔═══════════════════════════════════════════════════════════════╗"
    )
    .unwrap();
    writeln!(&mut output, "║  {:^59}  ║", label).unwrap();
    writeln!(
        &mut output,
        "╚═══════════════════════════════════════════════════════════════╝\n"
    )
    .unwrap();

    writeln!(&mut output, "  Endpoint: {}:{}", result.host, result.port).unwrap();
    writeln!(&mut output).unwrap();

    writeln!(
        &mut output,
        "┌─ Negotiated Connection ─────────────────────────────────────"
    )
    .unwrap();
    writeln!(&mut output, "│  Protocol:     {}", result.cipher.protocol).unwrap();
    writeln!(&mut output, "│  Cipher Suite: {}", result.cipher.name).unwrap();
    writeln!(&mut output, "│  Cipher Bits:  {}", result.cipher.bits).unwrap();
    writeln!(
        &mut output,
        "└────────────────────────────────────────────────────────────────\n"
    )
    .unwrap();

    if !result.version_support.is_empty() {
        writeln!(
            &mut output,
            "┌─ TLS Version Support ───────────────────────────────────────"
        )
        .unwrap();
        for probe in &result.version_support {
            let status = if probe.supported { "Yes" } else { "No" };
            let marker = if probe.supported { "+" } else { "-" };
            writeln!(&mut output, "│  [{}] {}: {}", marker, probe.label, status).unwrap();
        }
        writeln!(
            &mut output,
            "└────────────────────────────────────────────────────────────────\n"
        )
        .unwrap();
    }

    if !result.cipher_scan.is_empty() {
        writeln!(
            &mut output,
            "┌─ Full Protocol / Cipher Scan ───────────────────────────────"
        )
        .unwrap();
        for protocol in &result.cipher_scan {
            writeln!(
                &mut output,
                "│  {}: {}/{} locally testable cipher suite{} supported",
                protocol.protocol,
                protocol.supported_ciphers.len(),
                protocol.tested_cipher_count,
                if protocol.tested_cipher_count == 1 {
                    ""
                } else {
                    "s"
                }
            )
            .unwrap();

            if protocol.supported_ciphers.is_empty() {
                writeln!(&mut output, "│    None detected").unwrap();
            } else {
                for cipher in &protocol.supported_ciphers {
                    writeln!(&mut output, "│    • {} ({} bits)", cipher.name, cipher.bits).unwrap();
                }
            }
        }
        writeln!(
            &mut output,
            "└────────────────────────────────────────────────────────────────\n"
        )
        .unwrap();
    }

    if result.cert_chain.is_empty() {
        writeln!(&mut output, "  No certificates presented by server.\n").unwrap();
    } else {
        output.push_str(&render_cert_details_list(
            &result.cert_chain,
            "Certificate Chain",
        ));
        if result.chain_sent_out_of_order {
            writeln!(
                &mut output,
                "{}\n",
                "  [!] Server sent its certificate chain out of path order; shown above reordered leaf → root. Strict TLS clients may reject this endpoint."
                    .yellow()
            )
            .unwrap();
        }
    }

    if let Some(validation) = &result.validation {
        render_validation(validation, &mut output);
    }

    output
}

pub fn render_ldap_config_check_result(result: &LdapConfigCheckResult) -> String {
    let mut output = String::new();

    writeln!(
        &mut output,
        "\n╔═══════════════════════════════════════════════════════════════╗"
    )
    .unwrap();
    writeln!(&mut output, "║  {:^59}  ║", "LDAP Base Configuration Test").unwrap();
    writeln!(
        &mut output,
        "╚═══════════════════════════════════════════════════════════════╝\n"
    )
    .unwrap();

    writeln!(
        &mut output,
        "  Endpoint: ldaps://{}:{}",
        result.host, result.port
    )
    .unwrap();
    writeln!(&mut output, "  Authentication: {}", result.authentication).unwrap();
    writeln!(&mut output, "  Search Base: RootDSE").unwrap();
    writeln!(&mut output).unwrap();

    writeln!(
        &mut output,
        "┌─ RootDSE Attributes ────────────────────────────────────────"
    )
    .unwrap();
    if result.attributes.is_empty() {
        writeln!(&mut output, "│  No attributes returned").unwrap();
    } else {
        for attr in &result.attributes {
            writeln!(&mut output, "│  {}", attr.name).unwrap();
            if attr.values.is_empty() {
                writeln!(&mut output, "│    None").unwrap();
            } else {
                for value in &attr.values {
                    writeln!(&mut output, "│    • {}", value).unwrap();
                }
            }
        }
    }
    writeln!(
        &mut output,
        "└────────────────────────────────────────────────────────────────\n"
    )
    .unwrap();

    output
}

pub fn render_ldap_config_check_error(
    host: &str,
    port: u16,
    authentication: &str,
    error: &str,
) -> String {
    let mut output = String::new();

    writeln!(
        &mut output,
        "\n╔═══════════════════════════════════════════════════════════════╗"
    )
    .unwrap();
    writeln!(&mut output, "║  {:^59}  ║", "LDAP Base Configuration Test").unwrap();
    writeln!(
        &mut output,
        "╚═══════════════════════════════════════════════════════════════╝\n"
    )
    .unwrap();

    writeln!(&mut output, "  Endpoint: ldaps://{}:{}", host, port).unwrap();
    writeln!(&mut output, "  Authentication: {authentication}").unwrap();
    writeln!(&mut output, "  Result: FAIL ({error})").unwrap();
    writeln!(&mut output).unwrap();

    output
}

fn render_validation(validation: &CertValidation, output: &mut String) {
    writeln!(
        output,
        "┌─ Certificate Validation ────────────────────────────────────"
    )
    .unwrap();

    if let Some(ref hostname) = validation.hostname_match {
        let marker = if hostname.passed { "+" } else { "-" };
        let label = if hostname.passed { "Pass" } else { "FAIL" };
        let line = format!(
            "│  [{}] Hostname Match: {} ({})",
            marker, label, hostname.message
        );
        write_validation_line(output, hostname.passed, line);
    }

    if let Some(ref expiry) = validation.expiry_check {
        let marker = if expiry.passed { "+" } else { "-" };
        let label = if expiry.passed { "Pass" } else { "FAIL" };
        let line = format!(
            "│  [{}] Expiry Check:   {} ({})",
            marker, label, expiry.message
        );
        write_validation_line(output, expiry.passed, line);
    }

    if let Some(ref chain) = validation.chain_valid {
        let marker = if chain.passed { "+" } else { "-" };
        let label = if chain.passed { "Pass" } else { "FAIL" };
        let line = format!(
            "│  [{}] Chain Valid:     {} ({})",
            marker, label, chain.message
        );
        write_validation_line(output, chain.passed, line);
    }

    writeln!(
        output,
        "└────────────────────────────────────────────────────────────────\n"
    )
    .unwrap();
}

fn write_validation_line(output: &mut String, passed: bool, line: String) {
    if passed {
        writeln!(output, "{line}").unwrap();
    } else {
        writeln!(output, "{}", line.red()).unwrap();
    }
}

/// Render what the toolbox could read out of an OpenSSL config.
///
/// Absent fields are shown as `—` rather than omitted: "this config does not set
/// O" is information, and silently dropping the row hides it.
pub fn render_config_summary(summary: &ConfigSummary, path: &str) -> String {
    let mut out = String::new();
    writeln!(&mut out, "\n┌─ Understood by this tool: {path}").ok();

    let show = |label: &str, value: &Option<String>| -> String {
        format!("│  {label:<22}{}", value.as_deref().unwrap_or("—"))
    };
    writeln!(&mut out, "{}", show("Common name", &summary.common_name)).ok();
    writeln!(&mut out, "{}", show("Organization", &summary.organization)).ok();
    writeln!(&mut out, "{}", show("Org unit", &summary.org_unit)).ok();
    writeln!(&mut out, "{}", show("Country", &summary.country)).ok();
    writeln!(&mut out, "{}", show("State", &summary.state)).ok();
    writeln!(&mut out, "{}", show("Locality", &summary.locality)).ok();
    writeln!(&mut out, "{}", show("Email", &summary.email)).ok();
    writeln!(
        &mut out,
        "│  {:<22}{}",
        "Key size",
        summary
            .key_size
            .map(|bits| format!("{bits} bits"))
            .unwrap_or_else(|| "—".to_string())
    )
    .ok();
    writeln!(
        &mut out,
        "{}",
        show("Extended key usage", &summary.extended_key_usage)
    )
    .ok();

    if summary.sans.is_empty() {
        writeln!(&mut out, "│  {:<22}none", "SANs").ok();
    } else {
        writeln!(&mut out, "│  {:<22}", "SANs").ok();
        for san in &summary.sans {
            writeln!(&mut out, "│    {:<10} {}", san.kind.config_key(), san.value).ok();
        }
    }

    if !summary.sections.is_empty() {
        writeln!(
            &mut out,
            "│  {:<22}{}",
            "Sections",
            summary.sections.join(", ")
        )
        .ok();
    }

    for warning in &summary.warnings {
        writeln!(&mut out, "│  {} {}", "!".yellow(), warning).ok();
    }

    writeln!(
        &mut out,
        "└────────────────────────────────────────────────────────────────\n"
    )
    .ok();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssl_toolbox_core::{CipherInfo, TlsVersionProbeResult, ValidationResult};

    #[test]
    fn render_tls_check_result_includes_key_sections() {
        let result = TlsCheckResult {
            host: "example.com".to_string(),
            port: 443,
            cipher: CipherInfo {
                name: "TLS_AES_256_GCM_SHA384".to_string(),
                bits: 256,
                protocol: "TLSv1.3".to_string(),
            },
            cert_chain: vec![CertDetails {
                common_name: "example.com".to_string(),
                sans: vec!["example.com".to_string(), "www.example.com".to_string()],
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2027-01-01T00:00:00Z".to_string(),
                issuer: "Example Issuer".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 2048,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "01".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            }],
            cert_chain_pem: Vec::new(),
            version_support: vec![TlsVersionProbeResult {
                label: "TLS 1.3".to_string(),
                supported: true,
            }],
            cipher_scan: vec![],
            validation: Some(CertValidation {
                hostname_match: Some(ValidationResult {
                    passed: true,
                    message: "matched".to_string(),
                }),
                expiry_check: None,
                chain_valid: None,
            }),
            chain_sent_out_of_order: false,
            key_exchange_group: None,
            pq_group_probes: Vec::new(),
            assessment: Default::default(),
        };

        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");

        assert!(rendered.contains("HTTPS Endpoint Verification"));
        assert!(rendered.contains("Endpoint: example.com:443"));
        assert!(rendered.contains("TLS Version Support"));
        assert!(rendered.contains("Certificate Validation"));
        assert!(rendered.contains("Certificate Chain"));
        assert!(rendered.contains("CommonName: example.com"));
        assert!(
            rendered.find("Certificate Chain").unwrap()
                < rendered.find("Certificate Validation").unwrap()
        );
    }

    #[test]
    fn render_tls_check_result_warns_when_chain_sent_out_of_order() {
        let mut result = TlsCheckResult {
            host: "example.com".to_string(),
            port: 443,
            cipher: CipherInfo {
                name: "TLS_AES_256_GCM_SHA384".to_string(),
                bits: 256,
                protocol: "TLSv1.3".to_string(),
            },
            cert_chain: vec![CertDetails {
                common_name: "example.com".to_string(),
                sans: Vec::new(),
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2027-01-01T00:00:00Z".to_string(),
                issuer: "Example Issuer".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 2048,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "01".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            }],
            cert_chain_pem: Vec::new(),
            version_support: Vec::new(),
            cipher_scan: Vec::new(),
            validation: None,
            chain_sent_out_of_order: true,
            key_exchange_group: None,
            pq_group_probes: Vec::new(),
            assessment: Default::default(),
        };

        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");
        assert!(
            rendered.contains("out of path order"),
            "expected an out-of-order warning, got:\n{rendered}"
        );

        result.chain_sent_out_of_order = false;
        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");
        assert!(!rendered.contains("out of path order"));
    }

    #[test]
    fn render_validation_colors_failing_checks() {
        let validation = CertValidation {
            hostname_match: None,
            expiry_check: None,
            chain_valid: Some(ValidationResult {
                passed: false,
                message: "chain failed".to_string(),
            }),
        };
        let mut rendered = String::new();

        render_validation(&validation, &mut rendered);

        let chain_line = rendered
            .lines()
            .find(|line| line.contains("Chain Valid"))
            .unwrap();
        assert!(chain_line.starts_with("\x1b["));
        assert!(chain_line.contains("│  [-] Chain Valid:     FAIL (chain failed)"));
    }

    #[test]
    fn certificate_label_handles_root_first_chains() {
        let cert_chain = vec![
            CertDetails {
                common_name: "Test Root".to_string(),
                sans: vec![],
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2036-01-01T00:00:00Z".to_string(),
                issuer: "Test Root".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 4096,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "01".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            },
            CertDetails {
                common_name: "Test Intermediate".to_string(),
                sans: vec![],
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2031-01-01T00:00:00Z".to_string(),
                issuer: "Test Root".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 3072,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "02".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            },
            CertDetails {
                common_name: "leaf.example.com".to_string(),
                sans: vec![],
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2027-01-01T00:00:00Z".to_string(),
                issuer: "Test Intermediate".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 2048,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "03".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            },
        ];

        assert_eq!(certificate_label(&cert_chain, 0), "Root / Top of Chain");
        assert_eq!(
            certificate_label(&cert_chain, 1),
            "Intermediate Certificate"
        );
        assert_eq!(certificate_label(&cert_chain, 2), "Leaf Certificate");
    }

    #[test]
    fn certificate_label_handles_leaf_first_chains() {
        let cert_chain = vec![
            CertDetails {
                common_name: "leaf.example.com".to_string(),
                sans: vec![],
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2027-01-01T00:00:00Z".to_string(),
                issuer: "Test Intermediate".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 2048,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "03".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            },
            CertDetails {
                common_name: "Test Intermediate".to_string(),
                sans: vec![],
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2031-01-01T00:00:00Z".to_string(),
                issuer: "Test Root".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 3072,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "02".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            },
            CertDetails {
                common_name: "Test Root".to_string(),
                sans: vec![],
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2036-01-01T00:00:00Z".to_string(),
                issuer: "Test Root".to_string(),
                signature_algorithm: "sha256WithRSAEncryption".to_string(),
                public_key_bits: 4096,
                public_key_algorithm: String::new(),
                public_key_curve: None,
                serial_number: "01".to_string(),
                sha1_fingerprint: "sha1".to_string(),
                sha256_fingerprint: "sha256".to_string(),
            },
        ];

        assert_eq!(certificate_label(&cert_chain, 0), "Leaf Certificate");
        assert_eq!(
            certificate_label(&cert_chain, 1),
            "Intermediate Certificate"
        );
        assert_eq!(certificate_label(&cert_chain, 2), "Root / Top of Chain");
    }
}
