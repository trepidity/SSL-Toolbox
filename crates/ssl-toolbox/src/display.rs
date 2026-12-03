use std::fmt::Write as _;

use crossterm::style::Stylize;
use ssl_toolbox_core::{
    CertDetails, CertValidation, ConfigSummary, CryptoAssessment, FindingSeverity,
    LdapConfigCheckResult, PfxDetails, PqStatus, PrivateKeySummary, RiskLevel, TlsCheckResult,
};

/// Remove ANSI escape sequences (CSI `ESC [ ... <final byte>`) so text rendered
/// for the terminal can be saved as plain text (EPV-ADR-027).
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'[') {
            chars.next();
            // Parameter and intermediate bytes, then one final byte 0x40-0x7e.
            for c in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    break;
                }
            }
        }
    }
    out
}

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
    let algorithm = if details.public_key_algorithm.is_empty() {
        "Unknown"
    } else {
        details.public_key_algorithm.as_str()
    };
    let curve = details
        .public_key_curve
        .as_deref()
        .map(|curve| format!(" {curve}"))
        .unwrap_or_default();
    writeln!(
        output,
        "{prefix}  Public Key: {algorithm}{curve} {}-bit",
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
        "│  Key Exchange: {}",
        ssl_toolbox_core::assessment::negotiated_key_exchange(result)
    )
    .unwrap();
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

    if !result.pq_group_probes.is_empty() {
        writeln!(
            &mut output,
            "┌─ Post-Quantum Key Exchange ─────────────────────────────────"
        )
        .unwrap();
        writeln!(&mut output, "│  PQ key exchange groups:").unwrap();
        for probe in &result.pq_group_probes {
            let status = if probe.supported { "Yes" } else { "No" };
            let marker = if probe.supported { "+" } else { "-" };
            writeln!(&mut output, "│  [{}] {}: {}", marker, probe.group, status).unwrap();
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

    render_security_assessment(&result.assessment, &mut output);

    output
}

/// Render the verdict, PQ readiness and findings. Wording comes from core and
/// is printed verbatim (EPV-ADR-009).
fn render_security_assessment(assessment: &CryptoAssessment, output: &mut String) {
    writeln!(
        output,
        "┌─ Security Assessment ───────────────────────────────────────"
    )
    .unwrap();

    let verdict = match assessment.risk.level {
        RiskLevel::AtRisk => "│  Verdict:        AT RISK".red(),
        RiskLevel::Interim => {
            "│  Verdict:        INTERIM — stopgap crypto, plan migration".yellow()
        }
        RiskLevel::NotAtRisk => "│  Verdict:        NOT AT RISK".green(),
    };
    writeln!(output, "{verdict}").unwrap();

    let pq = &assessment.pq;
    writeln!(
        output,
        "│  Key Exchange:   {} — {}",
        pq_status_label(pq.key_exchange),
        pq.key_exchange_detail
    )
    .unwrap();
    writeln!(
        output,
        "│  Authentication: {} — {}",
        pq_status_label(pq.authentication),
        pq.authentication_detail
    )
    .unwrap();
    if pq.pq_safe {
        writeln!(output, "{}", "│  PQ-safe:        YES".green()).unwrap();
    } else {
        writeln!(output, "{}", "│  PQ-safe:        NO".red()).unwrap();
    }

    writeln!(output, "│").unwrap();
    for finding in &assessment.findings {
        match finding.severity {
            FindingSeverity::Critical => writeln!(
                output,
                "{}",
                format!("│  [CRITICAL] {}: {}", finding.subject, finding.message).red()
            ),
            FindingSeverity::Warning => writeln!(
                output,
                "{}",
                format!("│  [WARNING] {}: {}", finding.subject, finding.message).yellow()
            ),
            FindingSeverity::Info => {
                writeln!(output, "│  [INFO] {}: {}", finding.subject, finding.message)
            }
        }
        .unwrap();
    }
    if !assessment
        .findings
        .iter()
        .any(|finding| finding.severity != FindingSeverity::Info)
    {
        writeln!(output, "│  No weak protocols, ciphers or keys found.").unwrap();
    }

    writeln!(
        output,
        "└────────────────────────────────────────────────────────────────\n"
    )
    .unwrap();
}

fn pq_status_label(status: PqStatus) -> &'static str {
    match status {
        PqStatus::Vulnerable => "Vulnerable",
        PqStatus::Hybrid => "Hybrid",
        PqStatus::PostQuantum => "PostQuantum",
        PqStatus::Unknown => "Unknown",
    }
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
    } else {
        // EPV-ADR-030: `--no-verify` leaves the chain check out; say so rather
        // than leave a gap that reads as a pass.
        let line = "│  [ ] Chain Valid:     not checked (--no-verify)".to_string();
        write_validation_line(output, true, line);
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
    use ssl_toolbox_core::{
        CipherInfo, CryptoAssessment, EndpointRisk, FindingCategory, FindingSeverity,
        KeyExchangeGroupProbe, PqReadiness, PqStatus, RiskLevel, SecurityFinding,
        TlsVersionProbeResult, ValidationResult,
    };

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
            peer_temp_key_bits: None,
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
            peer_temp_key_bits: None,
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

    fn sample_cert(algorithm: &str, curve: Option<&str>, bits: u32) -> CertDetails {
        CertDetails {
            common_name: "example.com".to_string(),
            sans: Vec::new(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            not_after: "2027-01-01T00:00:00Z".to_string(),
            issuer: "Example Issuer".to_string(),
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            public_key_bits: bits,
            public_key_algorithm: algorithm.to_string(),
            public_key_curve: curve.map(str::to_string),
            serial_number: "01".to_string(),
            sha1_fingerprint: "sha1".to_string(),
            sha256_fingerprint: "sha256".to_string(),
        }
    }

    fn sample_finding(
        code: &str,
        severity: FindingSeverity,
        subject: &str,
        message: &str,
    ) -> SecurityFinding {
        SecurityFinding {
            code: code.to_string(),
            severity,
            category: FindingCategory::KeyExchange,
            subject: subject.to_string(),
            message: message.to_string(),
        }
    }

    fn assessed_result(level: RiskLevel, findings: Vec<SecurityFinding>) -> TlsCheckResult {
        TlsCheckResult {
            host: "example.com".to_string(),
            port: 443,
            cipher: CipherInfo {
                name: "TLS_AES_256_GCM_SHA384".to_string(),
                bits: 256,
                protocol: "TLSv1.3".to_string(),
            },
            cert_chain: vec![sample_cert("RSA", None, 2048)],
            cert_chain_pem: Vec::new(),
            version_support: vec![TlsVersionProbeResult {
                label: "TLS 1.3".to_string(),
                supported: true,
            }],
            cipher_scan: Vec::new(),
            validation: Some(CertValidation {
                hostname_match: Some(ValidationResult {
                    passed: true,
                    message: "matched".to_string(),
                }),
                expiry_check: None,
                chain_valid: None,
            }),
            chain_sent_out_of_order: false,
            key_exchange_group: Some("X25519".to_string()),
            pq_group_probes: Vec::new(),
            peer_temp_key_bits: None,
            assessment: CryptoAssessment {
                findings,
                pq: PqReadiness {
                    key_exchange: PqStatus::Vulnerable,
                    key_exchange_detail: "X25519".to_string(),
                    authentication: PqStatus::Vulnerable,
                    authentication_detail: "RSA 2048".to_string(),
                    negotiated_key_exchange: "X25519".to_string(),
                    pq_safe: false,
                },
                risk: EndpointRisk {
                    level,
                    at_risk: level == RiskLevel::AtRisk,
                    reasons: Vec::new(),
                },
            },
        }
    }

    fn line_containing<'a>(rendered: &'a str, needle: &str) -> &'a str {
        rendered
            .lines()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("no line contains {needle:?} in:\n{rendered}"))
    }

    fn assessment_box(rendered: &str) -> Vec<&str> {
        let start = rendered
            .lines()
            .position(|line| line.starts_with("┌─ Security Assessment ─"))
            .expect("Security Assessment box");
        rendered.lines().skip(start).collect()
    }

    /// EPV-SPEC-001 "CLI cert lines" and EPV-SPEC-002 curve addition.
    #[test]
    fn cert_lines_show_algorithm_curve_and_bits() {
        let rendered = render_cert_details_list(
            &[
                sample_cert("RSA", None, 2048),
                sample_cert("EC", Some("P-384"), 384),
                sample_cert("Ed25519", None, 256),
                sample_cert("", None, 2048),
            ],
            "Certificate Chain",
        );
        let lines: Vec<&str> = rendered
            .lines()
            .filter(|line| line.contains("Public Key"))
            .map(|line| line.trim_start_matches('│').trim())
            .collect();

        assert_eq!(
            lines,
            vec![
                "Public Key: RSA 2048-bit",
                "Public Key: EC P-384 384-bit",
                "Public Key: Ed25519 256-bit",
                "Public Key: Unknown 2048-bit",
            ]
        );
        assert!(!rendered.contains("Public Key Bits"));
    }

    /// EPV-SPEC-001 V-5: key exchange line in Negotiated Connection.
    #[test]
    fn negotiated_connection_shows_key_exchange_group_or_unknown() {
        let mut result = assessed_result(RiskLevel::AtRisk, Vec::new());
        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");
        assert!(
            rendered.contains("│  Cipher Bits:  256\n│  Key Exchange: X25519\n"),
            "{rendered}"
        );

        result.key_exchange_group = None;
        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");
        assert!(
            rendered.contains("│  Key Exchange: Unknown\n"),
            "{rendered}"
        );
    }

    /// EPV-ADR-031: groupless DHE shows its size, static RSA shows `RSA`.
    #[test]
    fn negotiated_connection_shows_dhe_size_and_static_rsa() {
        let mut result = assessed_result(RiskLevel::AtRisk, Vec::new());
        result.key_exchange_group = None;
        result.cipher.name = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256".to_string();
        result.cipher.protocol = "TLSv1.2".to_string();
        result.peer_temp_key_bits = Some(2048);
        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");
        assert!(
            rendered.contains("│  Key Exchange: DHE 2048\n"),
            "{rendered}"
        );

        result.cipher.name = "TLS_RSA_WITH_AES_128_CBC_SHA".to_string();
        result.peer_temp_key_bits = None;
        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");
        assert!(rendered.contains("│  Key Exchange: RSA\n"), "{rendered}");
    }

    /// EPV-SPEC-001 V-5 / EPV-SPEC-002 V-4: the probe box, after TLS Version
    /// Support, rendered without a full scan.
    #[test]
    fn pq_probe_box_follows_version_support_and_lists_each_group() {
        let mut result = assessed_result(RiskLevel::AtRisk, Vec::new());
        result.pq_group_probes = vec![
            KeyExchangeGroupProbe {
                group: "X25519MLKEM768".to_string(),
                supported: true,
            },
            KeyExchangeGroupProbe {
                group: "SecP256r1MLKEM768".to_string(),
                supported: false,
            },
        ];
        assert!(result.cipher_scan.is_empty(), "no full scan in this test");

        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");

        let version = rendered.find("┌─ TLS Version Support ─").unwrap();
        let pq = rendered.find("┌─ Post-Quantum Key Exchange ─").unwrap();
        let chain = rendered.find("Certificate Chain").unwrap();
        assert!(version < pq && pq < chain, "{rendered}");
        assert!(rendered.contains("│  PQ key exchange groups:\n"));
        assert!(rendered.contains("│  [+] X25519MLKEM768: Yes\n"));
        assert!(rendered.contains("│  [-] SecP256r1MLKEM768: No\n"));
        assert!(
            rendered.find("[+] X25519MLKEM768").unwrap()
                < rendered.find("[-] SecP256r1MLKEM768").unwrap()
        );

        result.pq_group_probes.clear();
        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");
        assert!(!rendered.contains("Post-Quantum Key Exchange"));
        assert!(!rendered.contains("PQ key exchange groups"));
    }

    /// EPV-SPEC-001 V-5 / EPV-SPEC-002 V-4: exact lines and order of the box.
    #[test]
    fn security_assessment_box_orders_verdict_status_findings_verbatim() {
        let result = assessed_result(
            RiskLevel::AtRisk,
            vec![
                sample_finding(
                    "CLASSICAL_KEY_EXCHANGE",
                    FindingSeverity::Critical,
                    "X25519",
                    "Key exchange is quantum-vulnerable.",
                ),
                sample_finding(
                    "INTERIM_CERTIFICATE_KEY",
                    FindingSeverity::Warning,
                    "leaf example.com",
                    "RSA 2048 is the legacy minimum.",
                ),
                sample_finding(
                    "PQ_KEY_EXCHANGE",
                    FindingSeverity::Info,
                    "X25519MLKEM768",
                    "Hybrid group accepted.",
                ),
            ],
        );

        let rendered = render_tls_check_result(&result, "HTTPS Endpoint Verification");

        assert!(
            rendered.find("┌─ Certificate Validation ─").unwrap()
                < rendered.find("┌─ Security Assessment ─").unwrap()
        );
        let plain: Vec<String> = assessment_box(&rendered)
            .into_iter()
            .map(strip_ansi)
            .collect();
        assert_eq!(
            plain[1..9],
            [
                "│  Verdict:        AT RISK",
                "│  Key Exchange:   Vulnerable — X25519",
                "│  Authentication: Vulnerable — RSA 2048",
                "│  PQ-safe:        NO",
                "│",
                "│  [CRITICAL] X25519: Key exchange is quantum-vulnerable.",
                "│  [WARNING] leaf example.com: RSA 2048 is the legacy minimum.",
                "│  [INFO] X25519MLKEM768: Hybrid group accepted.",
            ]
        );
        assert!(plain[9].starts_with("└"));
    }

    /// Colors: verdict, PQ-safe and finding lines.
    #[test]
    fn security_assessment_colors_verdict_pq_safe_and_findings() {
        let mut result = assessed_result(
            RiskLevel::AtRisk,
            vec![
                sample_finding("A", FindingSeverity::Critical, "s", "m"),
                sample_finding("B", FindingSeverity::Warning, "s", "m"),
                sample_finding("C", FindingSeverity::Info, "s", "m"),
            ],
        );
        let red = "\x1b[38;5;9m";
        let yellow = "\x1b[38;5;11m";
        let green = "\x1b[38;5;10m";

        let rendered = render_tls_check_result(&result, "t");
        assert!(line_containing(&rendered, "Verdict:").starts_with(red));
        assert!(line_containing(&rendered, "PQ-safe:").starts_with(red));
        assert!(line_containing(&rendered, "[CRITICAL]").starts_with(red));
        assert!(line_containing(&rendered, "[WARNING]").starts_with(yellow));
        assert!(
            line_containing(&rendered, "[INFO]").starts_with("│"),
            "info lines are plain"
        );

        result.assessment.risk.level = RiskLevel::Interim;
        result.assessment.pq.pq_safe = true;
        let rendered = render_tls_check_result(&result, "t");
        assert!(line_containing(&rendered, "Verdict:").starts_with(yellow));
        assert!(line_containing(&rendered, "PQ-safe:").starts_with(green));

        result.assessment.risk.level = RiskLevel::NotAtRisk;
        let rendered = render_tls_check_result(&result, "t");
        assert!(line_containing(&rendered, "Verdict:").starts_with(green));
    }

    #[test]
    fn verdict_text_for_each_level() {
        for (level, expected) in [
            (RiskLevel::AtRisk, "│  Verdict:        AT RISK"),
            (
                RiskLevel::Interim,
                "│  Verdict:        INTERIM — stopgap crypto, plan migration",
            ),
            (RiskLevel::NotAtRisk, "│  Verdict:        NOT AT RISK"),
        ] {
            let rendered = render_tls_check_result(&assessed_result(level, Vec::new()), "t");
            assert_eq!(strip_ansi(line_containing(&rendered, "Verdict:")), expected);
        }
    }

    /// No Critical/Warning findings: the all-clear line, and an Info finding
    /// does not suppress it.
    #[test]
    fn security_assessment_reports_clear_when_only_info_findings() {
        let result = assessed_result(
            RiskLevel::NotAtRisk,
            vec![sample_finding(
                "PQ_KEY_EXCHANGE",
                FindingSeverity::Info,
                "X25519MLKEM768",
                "Hybrid group accepted.",
            )],
        );

        let rendered = render_tls_check_result(&result, "t");
        let plain: Vec<String> = assessment_box(&rendered)
            .into_iter()
            .map(strip_ansi)
            .collect();

        assert!(plain.contains(&"│  No weak protocols, ciphers or keys found.".to_string()));
        assert!(plain.contains(&"│  [INFO] X25519MLKEM768: Hybrid group accepted.".to_string()));

        let rendered =
            render_tls_check_result(&assessed_result(RiskLevel::NotAtRisk, Vec::new()), "t");
        assert!(rendered.contains("│  No weak protocols, ciphers or keys found.\n"));
    }

    #[test]
    fn security_assessment_has_no_clear_line_when_a_warning_exists() {
        let result = assessed_result(
            RiskLevel::Interim,
            vec![sample_finding(
                "NO_TLS13",
                FindingSeverity::Warning,
                "TLS 1.3",
                "m",
            )],
        );
        let rendered = render_tls_check_result(&result, "t");
        assert!(!rendered.contains("No weak protocols"));
    }

    #[test]
    fn strip_ansi_removes_colour_and_keeps_text() {
        assert_eq!(
            strip_ansi("\x1b[38;5;9mAT RISK\x1b[0m and \x1b[1;31mred\x1b[0m."),
            "AT RISK and red."
        );
        assert_eq!(strip_ansi("plain \u{2713} text"), "plain \u{2713} text");
        assert_eq!(strip_ansi("trailing \x1b"), "trailing ");
    }

    /// EPV-ADR-030: an unchecked chain is rendered as such, not omitted.
    #[test]
    fn render_validation_shows_an_unchecked_chain_as_not_checked() {
        let pass = |message: &str| {
            Some(ValidationResult {
                passed: true,
                message: message.to_string(),
            })
        };
        let validation = CertValidation {
            hostname_match: pass("matches CN"),
            expiry_check: pass("valid"),
            chain_valid: None,
        };
        let mut rendered = String::new();
        render_validation(&validation, &mut rendered);
        assert!(rendered.contains("[+] Hostname Match: Pass (matches CN)"));
        assert!(rendered.contains("[ ] Chain Valid:     not checked (--no-verify)"));
        assert!(!rendered.contains("\x1b["), "not rendered as a failure");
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
