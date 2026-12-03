//! Weak-crypto, RSA/EC exposure, post-quantum readiness and endpoint risk
//! verdict (EPV-SPEC-001, EPV-SPEC-002, EPV-ADR-005).
//!
//! `assess` is pure: it reads the raw facts already on a [`TlsCheckResult`] and
//! returns a [`CryptoAssessment`]. Network code sets the facts; nothing here does
//! I/O.

use crate::{
    CertDetails, CertValidation, CipherInfo, CryptoAssessment, EndpointRisk, FindingCategory,
    FindingSeverity, KeyExchangeGroupProbe, PqReadiness, PqStatus, RiskLevel, SecurityFinding,
    TlsCheckResult,
};
use std::cmp::Reverse;

const LABEL_SSL30: &str = "SSL 3.0";
const LABEL_TLS10: &str = "TLS 1.0";
const LABEL_TLS11: &str = "TLS 1.1";
const LABEL_TLS13: &str = "TLS 1.3";

/// Assess the weak-crypto and post-quantum posture of a TLS check result.
///
/// Findings are sorted by severity (descending), then category, then insertion
/// order. Reads `cipher`, `version_support`, `cipher_scan`, `cert_chain`,
/// `key_exchange_group`, `pq_group_probes` and `validation`; ignores any existing
/// `assessment`. The returned `risk` is the verdict over the findings.
pub fn assess(result: &TlsCheckResult) -> CryptoAssessment {
    let mut findings = Vec::new();

    protocol_findings(result, &mut findings);
    cipher_findings(result, &mut findings);

    let (key_exchange, key_exchange_detail) = key_exchange_status(result);
    key_exchange_findings(result, key_exchange, &mut findings);

    certificate_findings(&result.cert_chain, &mut findings);
    validation_findings(result.validation.as_ref(), &mut findings);
    let (authentication, authentication_detail) = authentication_status(&result.cert_chain);

    // Stable sort: ties keep insertion order.
    findings.sort_by_key(|finding| (Reverse(finding.severity), finding.category));

    let pq_safe = matches!(key_exchange, PqStatus::Hybrid | PqStatus::PostQuantum)
        && authentication == PqStatus::PostQuantum;

    let risk = endpoint_risk(&findings);

    CryptoAssessment {
        findings,
        pq: PqReadiness {
            key_exchange,
            key_exchange_detail,
            authentication,
            authentication_detail,
            pq_safe,
            negotiated_key_exchange: negotiated_key_exchange(result),
        },
        risk,
    }
}

/// The verdict over sorted findings (EPV-SPEC-002): `AtRisk` if any is Critical,
/// else `Interim` if any is Warning, else `NotAtRisk`. Reasons are
/// `"<CODE> <subject>"` for each finding of the deciding severity.
fn endpoint_risk(findings: &[SecurityFinding]) -> EndpointRisk {
    let (level, deciding) = if findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Critical)
    {
        (RiskLevel::AtRisk, Some(FindingSeverity::Critical))
    } else if findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Warning)
    {
        (RiskLevel::Interim, Some(FindingSeverity::Warning))
    } else {
        (RiskLevel::NotAtRisk, None)
    };
    let reasons = findings
        .iter()
        .filter(|f| Some(f.severity) == deciding)
        .map(|f| format!("{} {}", f.code, f.subject))
        .collect();
    EndpointRisk {
        level,
        at_risk: level == RiskLevel::AtRisk,
        reasons,
    }
}

/// Add a finding computed outside `assess`, restore the sort order (it lands
/// after existing findings of the same severity and category) and recompute the
/// verdict.
pub(crate) fn add_finding(assessment: &mut CryptoAssessment, added: SecurityFinding) {
    assessment.findings.push(added);
    assessment
        .findings
        .sort_by_key(|finding| (Reverse(finding.severity), finding.category));
    assessment.risk = endpoint_risk(&assessment.findings);
}

/// EPV-ADR-008: the default handshake failed but the legacy probe profile worked.
pub(crate) fn legacy_only_endpoint_finding(host: &str, port: u16) -> SecurityFinding {
    finding(
        "LEGACY_ONLY_ENDPOINT",
        FindingSeverity::Critical,
        FindingCategory::Protocol,
        format!("{host}:{port}"),
        "A default modern client (OpenSSL 3.5) cannot connect; the endpoint only accepted legacy protocol or cipher settings.",
    )
}

fn finding(
    code: &str,
    severity: FindingSeverity,
    category: FindingCategory,
    subject: impl Into<String>,
    message: impl Into<String>,
) -> SecurityFinding {
    SecurityFinding {
        code: code.to_string(),
        severity,
        category,
        subject: subject.into(),
        message: message.into(),
    }
}

// ---- protocol ----

/// EPV-ADR-026: the label findings use for a protocol, from OpenSSL's
/// `version_str` (`SSLv3`, `TLSv1`, `TLSv1.2`, ...). Any other string, including
/// a label that is already normalised, is returned unchanged.
fn protocol_label(protocol: &str) -> &str {
    match protocol {
        "SSLv3" => LABEL_SSL30,
        "TLSv1" | "TLSv1.0" => LABEL_TLS10,
        "TLSv1.1" => LABEL_TLS11,
        "TLSv1.2" => "TLS 1.2",
        "TLSv1.3" => LABEL_TLS13,
        other => other,
    }
}

fn protocol_supported(result: &TlsCheckResult, label: &str) -> bool {
    result
        .version_support
        .iter()
        .any(|probe| probe.label == label && probe.supported)
}

fn protocol_findings(result: &TlsCheckResult, findings: &mut Vec<SecurityFinding>) {
    if result.version_support.is_empty() {
        let legacy = match result.cipher.protocol.as_str() {
            "SSLv3" => Some(LABEL_SSL30),
            "TLSv1" | "TLSv1.0" => Some(LABEL_TLS10),
            "TLSv1.1" => Some(LABEL_TLS11),
            _ => None,
        };
        if let Some(label) = legacy {
            findings.push(legacy_protocol_finding(label));
        }
        if result.cipher.protocol != "TLSv1.3" {
            findings.push(no_tls13_finding());
        }
        return;
    }

    for label in [LABEL_TLS10, LABEL_TLS11] {
        if protocol_supported(result, label) {
            findings.push(legacy_protocol_finding(label));
        }
    }
    // EPV-ADR-024: a negotiated TLS 1.3 session proves support.
    if result.cipher.protocol != "TLSv1.3" && !protocol_supported(result, LABEL_TLS13) {
        findings.push(no_tls13_finding());
    }
}

fn legacy_protocol_finding(label: &str) -> SecurityFinding {
    finding(
        "LEGACY_PROTOCOL",
        FindingSeverity::Critical,
        FindingCategory::Protocol,
        label,
        format!("{label} is deprecated and should be disabled."),
    )
}

fn no_tls13_finding() -> SecurityFinding {
    finding(
        "NO_TLS13",
        FindingSeverity::Warning,
        FindingCategory::Protocol,
        LABEL_TLS13,
        "TLS 1.3 is not supported; post-quantum hybrid key exchange requires TLS 1.3.",
    )
}

// ---- cipher suites ----

/// A cipher-suite name split into upper-case tokens, so IANA
/// (`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`) and OpenSSL (`ECDHE-RSA-AES128-SHA`)
/// spellings are matched the same way.
struct SuiteName {
    upper: String,
    tokens: Vec<String>,
}

impl SuiteName {
    fn new(name: &str) -> Self {
        let upper = name.to_ascii_uppercase();
        let tokens = upper
            .split(['_', '-'])
            .filter(|token| !token.is_empty())
            .map(str::to_string)
            .collect();
        Self { upper, tokens }
    }

    fn has_token(&self, wanted: &str) -> bool {
        self.tokens.iter().any(|token| token == wanted)
    }

    fn is_iana(&self) -> bool {
        self.upper.starts_with("TLS_")
    }

    /// TLS 1.3 suites (`TLS_AES_256_GCM_SHA384`) name no key exchange.
    fn is_tls13(&self) -> bool {
        self.is_iana() && !self.upper.contains("_WITH_")
    }

    fn is_aead(&self) -> bool {
        self.upper.contains("GCM")
            || self.upper.contains("CCM")
            || self.upper.contains("CHACHA20-POLY1305")
            || self.upper.contains("CHACHA20_POLY1305")
    }

    fn is_weak(&self, bits: i32) -> bool {
        let export = self
            .tokens
            .iter()
            .any(|token| token == "EXPORT" || is_exp_token(token));
        let anonymous = self.has_token("ANON") || self.has_token("ADH") || self.has_token("AECDH");
        let des = self.has_token("DES")
            || self.has_token("DES40")
            || self.has_token("3DES")
            || self.upper.contains("DES-CBC3")
            || self.upper.contains("DES_CBC3")
            || self.upper.contains("DES_EDE")
            || self.upper.contains("DES-EDE");
        self.has_token("NULL")
            || export
            || anonymous
            || self.has_token("RC4")
            || des
            || self.has_token("RC2")
            || self.has_token("IDEA")
            || self.has_token("MD5")
            || bits < 128
    }

    fn lacks_forward_secrecy(&self) -> bool {
        if self.is_iana() {
            return self.upper.starts_with("TLS_RSA_WITH_");
        }
        !["ECDHE-", "DHE-", "EDH-", "ADH-", "AECDH-"]
            .iter()
            .any(|prefix| self.upper.starts_with(prefix))
    }

    /// A CBC block-cipher suite: IANA `_CBC_`, or an OpenSSL name of an
    /// AES/CAMELLIA/ARIA/SEED/IDEA/DES suite that is not AEAD (EPV-ADR-007).
    /// Stream (RC4) and NULL suites are not CBC.
    fn is_cbc(&self) -> bool {
        if self.is_tls13() || self.is_aead() {
            return false;
        }
        self.has_token("CBC")
            || self.tokens.iter().any(|token| {
                token.starts_with("AES")
                    || token.starts_with("CAMELLIA")
                    || token.starts_with("ARIA")
                    || matches!(token.as_str(), "SEED" | "IDEA" | "DES" | "DES40" | "3DES")
            })
    }

    fn truncated_tag(&self) -> bool {
        self.upper.contains("CCM_8") || self.upper.contains("CCM8")
    }

    /// The key-exchange family named by a TLS <= 1.2 suite.
    fn key_exchange_kind(&self) -> &'static str {
        if self.is_iana() {
            let kx = self
                .upper
                .trim_start_matches("TLS_")
                .split("_WITH_")
                .next()
                .unwrap_or("");
            if kx.starts_with("ECDHE") {
                "ECDHE"
            } else if kx.starts_with("ECDH") {
                "ECDH"
            } else if kx.starts_with("DH") {
                "DHE"
            } else {
                "RSA"
            }
        } else if self.upper.starts_with("ECDHE-") || self.upper.starts_with("AECDH-") {
            "ECDHE"
        } else if self.upper.starts_with("ECDH-") {
            "ECDH"
        } else if ["DHE-", "EDH-", "ADH-", "DH-"]
            .iter()
            .any(|prefix| self.upper.starts_with(prefix))
        {
            "DHE"
        } else {
            "RSA"
        }
    }
}

/// `EXP`, `EXP1024` and similar export tokens, but not words that merely start
/// with those letters.
fn is_exp_token(token: &str) -> bool {
    token
        .strip_prefix("EXP")
        .is_some_and(|rest| rest.chars().all(|ch| ch.is_ascii_digit()))
}

fn is_unnamed(name: &str) -> bool {
    name.is_empty() || name.eq_ignore_ascii_case("Unknown")
}

/// Findings for the negotiated suite and every suite the cipher scan found, one
/// per (code, suite name).
fn cipher_findings(result: &TlsCheckResult, findings: &mut Vec<SecurityFinding>) {
    let negotiated = (&result.cipher, result.cipher.protocol.as_str());
    let scanned = result.cipher_scan.iter().flat_map(|scan| {
        scan.supported_ciphers
            .iter()
            .map(move |cipher| (cipher, scan.protocol.as_str()))
    });

    let mut seen: Vec<(String, String)> = Vec::new();
    for (cipher, protocol) in std::iter::once(negotiated).chain(scanned) {
        if is_unnamed(&cipher.name) {
            continue;
        }
        let name = cipher.name.to_ascii_uppercase();
        for found in suite_findings(cipher, protocol) {
            let key = (found.code.clone(), name.clone());
            if !seen.contains(&key) {
                seen.push(key);
                findings.push(found);
            }
        }
    }
}

fn suite_findings(cipher: &CipherInfo, protocol: &str) -> Vec<SecurityFinding> {
    let suite = SuiteName::new(&cipher.name);
    let subject = format!("{} ({})", cipher.name, protocol_label(protocol));
    let mut out = Vec::new();
    let mut add = |code: &str, severity: FindingSeverity, message: &str| {
        out.push(finding(
            code,
            severity,
            FindingCategory::Cipher,
            &subject,
            message,
        ));
    };

    if suite.is_weak(cipher.bits) {
        add(
            "WEAK_CIPHER",
            FindingSeverity::Critical,
            "Cipher suite is weak (NULL, export, anonymous, RC4, DES, 3DES, RC2, IDEA, MD5 or under 128-bit).",
        );
    }
    if suite.is_cbc() {
        add(
            "CBC_MODE_CIPHER",
            FindingSeverity::Warning,
            "Cipher suite uses CBC mode; prefer an AEAD suite (GCM or ChaCha20-Poly1305).",
        );
    }
    if !suite.is_tls13() && suite.lacks_forward_secrecy() {
        add(
            "NO_FORWARD_SECRECY",
            FindingSeverity::Warning,
            "Cipher suite uses static RSA key exchange and provides no forward secrecy.",
        );
    }
    if suite.truncated_tag() {
        add(
            "TRUNCATED_TAG_CIPHER",
            FindingSeverity::Warning,
            "Cipher suite uses a truncated 8-byte authentication tag (CCM_8).",
        );
    }
    out
}

// ---- key exchange ----

fn group_status(group: &str) -> PqStatus {
    let upper = group.to_ascii_uppercase();
    if !upper.contains("MLKEM") {
        PqStatus::Vulnerable
    } else if upper.starts_with("MLKEM") {
        PqStatus::PostQuantum
    } else {
        PqStatus::Hybrid
    }
}

fn status_rank(status: PqStatus) -> u8 {
    match status {
        PqStatus::PostQuantum => 3,
        PqStatus::Hybrid => 2,
        PqStatus::Vulnerable => 1,
        PqStatus::Unknown => 0,
    }
}

fn better(a: PqStatus, b: PqStatus) -> PqStatus {
    if status_rank(b) > status_rank(a) {
        b
    } else {
        a
    }
}

fn supported_probe_groups(probes: &[KeyExchangeGroupProbe]) -> impl Iterator<Item = &str> {
    probes
        .iter()
        .filter(|probe| probe.supported)
        .map(|probe| probe.group.as_str())
}

/// Status and detail of the key exchange (EPV-ADR-022). When the default
/// handshake negotiated a group, its classification is the status and the
/// probe-accepted groups are capability, kept in the detail. With no negotiated
/// group, the status is the best of the suite rule and every supported probe.
fn key_exchange_status(result: &TlsCheckResult) -> (PqStatus, String) {
    let group = result.key_exchange_group.as_deref();

    let (mut status, mut detail) = match group {
        Some(group) => (group_status(group), group.to_string()),
        None => {
            let suite = SuiteName::new(&result.cipher.name);
            if is_unnamed(&result.cipher.name) || suite.is_tls13() {
                (PqStatus::Unknown, "none".to_string())
            } else if let Some(bits) = groupless_dhe_bits(result) {
                (PqStatus::Vulnerable, format!("DHE {bits}"))
            } else {
                (
                    PqStatus::Vulnerable,
                    format!("none ({} key exchange)", suite.key_exchange_kind()),
                )
            }
        }
    };

    let extra: Vec<&str> = supported_probe_groups(&result.pq_group_probes)
        .filter(|probe| Some(*probe) != group)
        .collect();
    if group.is_none() {
        for probe in &extra {
            status = better(status, group_status(probe));
        }
    }
    if !extra.is_empty() {
        detail.push_str("; server also accepts ");
        detail.push_str(&extra.join(", "));
    }
    (status, detail)
}

/// The key exchange the Negotiated Connection line shows (EPV-ADR-031): the
/// negotiated group; for a groupless connection `DHE <bits>` when the suite is
/// DHE and the size is known, `RSA` for static RSA; `Unknown` otherwise.
pub fn negotiated_key_exchange(result: &TlsCheckResult) -> String {
    if let Some(group) = result.key_exchange_group.as_deref() {
        return group.to_string();
    }
    if let Some(bits) = groupless_dhe_bits(result) {
        return format!("DHE {bits}");
    }
    let suite = SuiteName::new(&result.cipher.name);
    if !is_unnamed(&result.cipher.name) && !suite.is_tls13() && suite.key_exchange_kind() == "RSA" {
        return "RSA".to_string();
    }
    "Unknown".to_string()
}

/// The DH size of a groupless TLS 1.2 DHE suite, when the handshake recorded it
/// (EPV-ADR-025).
fn groupless_dhe_bits(result: &TlsCheckResult) -> Option<u32> {
    if result.key_exchange_group.is_some() {
        return None;
    }
    let suite = SuiteName::new(&result.cipher.name);
    (suite.key_exchange_kind() == "DHE" && !suite.is_tls13())
        .then_some(result.peer_temp_key_bits)
        .flatten()
}

/// EPV-ADR-002: classical groups the NSA advisory keeps as the interim tier
/// (P-384, P-521, FFDH 3072 and above). Case-insensitive; `P-384`/`P-521` are
/// accepted as aliases of the OpenSSL names.
fn is_interim_group(group: &str) -> bool {
    [
        "secp384r1",
        "secp521r1",
        "p-384",
        "p-521",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192",
    ]
    .iter()
    .any(|interim| group.eq_ignore_ascii_case(interim))
}

/// Groups at the CNSA 2.0 grade: ML-KEM-1024, alone or as the P-384 hybrid.
fn is_cnsa_grade_group(group: &str) -> bool {
    ["SecP384r1MLKEM1024", "MLKEM1024"]
        .iter()
        .any(|cnsa| group.eq_ignore_ascii_case(cnsa))
}

/// EPV-ADR-022: a classical negotiated group next to accepted PQ probe groups
/// says so, so the finding explains why the status is not Hybrid.
fn with_selected_suffix(result: &TlsCheckResult, message: &str) -> String {
    let Some(negotiated) = result.key_exchange_group.as_deref() else {
        return message.to_string();
    };
    let accepted: Vec<&str> = supported_probe_groups(&result.pq_group_probes)
        .filter(|probe| *probe != negotiated && group_status(probe) != PqStatus::Vulnerable)
        .collect();
    if accepted.is_empty() {
        return message.to_string();
    }
    format!(
        "{}; the server accepts {} but selected {negotiated} for a client offering both.",
        message.trim_end_matches('.'),
        accepted.join(", ")
    )
}

fn key_exchange_findings(
    result: &TlsCheckResult,
    status: PqStatus,
    findings: &mut Vec<SecurityFinding>,
) {
    match status {
        PqStatus::Vulnerable => {
            let subject = match result.key_exchange_group.as_deref() {
                Some(group) => group.to_string(),
                None => SuiteName::new(&result.cipher.name)
                    .key_exchange_kind()
                    .to_string(),
            };
            // Only a named group, or groupless DHE of 3072 bits and above
            // (EPV-ADR-025), can be interim; every other groupless TLS <= 1.2
            // suite (ECDHE, static RSA, DHE of unknown or smaller size) stays
            // Critical.
            let interim = match result.key_exchange_group.as_deref() {
                Some(group) => is_interim_group(group),
                None => groupless_dhe_bits(result).is_some_and(|bits| bits >= 3072),
            };
            let (code, severity, base) = if interim {
                (
                    "INTERIM_KEY_EXCHANGE",
                    FindingSeverity::Warning,
                    "Key exchange relies on an interim-tier elliptic-curve or finite-field group (P-384, P-521 or FFDH 3072+) and is not post-quantum safe; migrate to ML-KEM.",
                )
            } else {
                (
                    "CLASSICAL_KEY_EXCHANGE",
                    FindingSeverity::Critical,
                    "Key exchange relies on classical RSA/elliptic-curve/finite-field cryptography and is not post-quantum safe.",
                )
            };
            findings.push(finding(
                code,
                severity,
                FindingCategory::KeyExchange,
                subject,
                with_selected_suffix(result, base),
            ));
        }
        PqStatus::Hybrid | PqStatus::PostQuantum => {
            let mut groups: Vec<&str> = Vec::new();
            for group in result
                .key_exchange_group
                .as_deref()
                .into_iter()
                .chain(supported_probe_groups(&result.pq_group_probes))
            {
                if group_status(group) != PqStatus::Vulnerable && !groups.contains(&group) {
                    groups.push(group);
                }
            }
            let message = if groups.iter().any(|group| is_cnsa_grade_group(group)) {
                "Key exchange uses a post-quantum ML-KEM group (CNSA 2.0 grade)."
            } else {
                "Key exchange uses a post-quantum ML-KEM group."
            };
            findings.push(finding(
                "PQ_KEY_EXCHANGE",
                FindingSeverity::Info,
                FindingCategory::KeyExchange,
                groups.join(", "),
                message,
            ));
        }
        PqStatus::Unknown => findings.push(finding(
            "KEY_EXCHANGE_UNKNOWN",
            FindingSeverity::Warning,
            FindingCategory::KeyExchange,
            "key exchange",
            "The key exchange group could not be determined.",
        )),
    }
}

// ---- certificates ----

/// Same rule as the CLI's `display.rs::is_self_signed`.
fn is_self_signed(cert: &CertDetails) -> bool {
    cert.common_name == cert.issuer
}

fn cert_subject(chain: &[CertDetails], index: usize) -> String {
    let cert = &chain[index];
    let position = if index == 0 {
        "leaf".to_string()
    } else if index == chain.len() - 1 && is_self_signed(cert) {
        "root".to_string()
    } else {
        format!("intermediate {index}")
    };
    format!("{position} {}", cert.common_name)
}

fn is_rsa(algorithm: &str) -> bool {
    matches!(algorithm, "RSA" | "RSA-PSS")
}

fn is_classical_key(algorithm: &str) -> bool {
    matches!(
        algorithm,
        "RSA" | "RSA-PSS" | "EC" | "Ed25519" | "Ed448" | "DSA"
    )
}

fn is_pq_key(algorithm: &str) -> bool {
    algorithm.starts_with("ML-DSA") || algorithm.starts_with("SLH-DSA")
}

fn is_weak_signature(signature: &str) -> bool {
    let lower = signature.to_ascii_lowercase();
    ["md2", "md4", "md5", "sha1"]
        .iter()
        .any(|weak| lower.contains(weak))
}

fn certificate_findings(chain: &[CertDetails], findings: &mut Vec<SecurityFinding>) {
    for (index, cert) in chain.iter().enumerate() {
        let subject = cert_subject(chain, index);
        let algorithm = cert.public_key_algorithm.as_str();
        let mut add = |code: &str, message: String| {
            findings.push(finding(
                code,
                FindingSeverity::Critical,
                FindingCategory::Certificate,
                &subject,
                message,
            ));
        };

        if is_rsa(algorithm) && cert.public_key_bits < 2048 {
            add(
                "WEAK_RSA_KEY",
                format!(
                    "RSA key is only {} bits; 2048 is the minimum.",
                    cert.public_key_bits
                ),
            );
        }
        if algorithm == "EC" && cert.public_key_bits < 256 {
            add(
                "WEAK_EC_KEY",
                format!(
                    "EC key is only {} bits; 256 is the minimum.",
                    cert.public_key_bits
                ),
            );
        }
        if algorithm == "DSA" {
            add(
                "DSA_KEY",
                "DSA keys are deprecated and not safe to rely on.".to_string(),
            );
        }
        if is_weak_signature(&cert.signature_algorithm) && !is_self_signed(cert) {
            add(
                "WEAK_SIGNATURE",
                format!(
                    "Certificate is signed with {}, which is broken.",
                    cert.signature_algorithm
                ),
            );
        }
        if let Some((code, severity, message)) = classical_key_finding(cert) {
            findings.push(finding(
                code,
                severity,
                FindingCategory::Certificate,
                &subject,
                message,
            ));
        }
    }
}

/// EPV-ADR-002 tiering of a classical certificate key. RSA/RSA-PSS at 2048 bits
/// and above and EC P-384/P-521 are the interim tier (Warning); every other
/// classical key (DSA, EdDSA, other curves, RSA under 2048) is Critical.
fn classical_key_finding(cert: &CertDetails) -> Option<(&'static str, FindingSeverity, String)> {
    let algorithm = cert.public_key_algorithm.as_str();
    if !is_classical_key(algorithm) {
        return None;
    }
    let curve = cert.public_key_curve.as_deref();
    let interim = if is_rsa(algorithm) {
        cert.public_key_bits >= 2048
    } else {
        algorithm == "EC" && matches!(curve, Some("P-384" | "P-521"))
    };
    if !interim {
        let label = if algorithm == "EC" {
            match curve {
                Some(curve) => format!("EC {curve}"),
                None => "EC".to_string(),
            }
        } else {
            algorithm.to_string()
        };
        let message = if algorithm == "EC" {
            format!(
                "Certificate key is {label}, which is not post-quantum safe and outside the interim tier (P-384, P-521)."
            )
        } else {
            format!("Certificate key is {label}, which is not post-quantum safe.")
        };
        return Some(("RSA_EC_CERTIFICATE_KEY", FindingSeverity::Critical, message));
    }
    let message = if is_rsa(algorithm) {
        if cert.public_key_bits < 3072 {
            format!(
                "Certificate key is {algorithm} {}, the legacy minimum; RSA-3072 or P-384 is the interim floor. Not post-quantum safe; plan migration to ML-DSA.",
                cert.public_key_bits
            )
        } else {
            format!(
                "Certificate key is {algorithm} {}, an interim stopgap that is not post-quantum safe; plan migration to ML-DSA.",
                cert.public_key_bits
            )
        }
    } else {
        format!(
            "Certificate key is EC {}, an interim stopgap that is not post-quantum safe; plan migration to ML-DSA.",
            curve.unwrap_or_default()
        )
    };
    Some(("INTERIM_CERTIFICATE_KEY", FindingSeverity::Warning, message))
}

/// EPV-ADR-012: each failed validation check is a Critical finding whose message
/// is the check's own. Checks that did not run produce nothing.
fn validation_findings(validation: Option<&CertValidation>, findings: &mut Vec<SecurityFinding>) {
    let Some(validation) = validation else {
        return;
    };
    for (subject, check) in [
        ("hostname", &validation.hostname_match),
        ("expiry", &validation.expiry_check),
        ("chain", &validation.chain_valid),
    ] {
        if let Some(check) = check.as_ref().filter(|check| !check.passed) {
            findings.push(finding(
                "CERTIFICATE_INVALID",
                FindingSeverity::Critical,
                FindingCategory::Certificate,
                subject,
                check.message.clone(),
            ));
        }
    }
}

fn signature_status(signature: &str) -> PqStatus {
    let upper = signature.to_ascii_uppercase();
    if ["ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA"]
        .iter()
        .any(|pq| upper.contains(pq))
    {
        PqStatus::PostQuantum
    } else if ["RSA", "ECDSA", "ED25519", "ED448", "DSA"]
        .iter()
        .any(|classical| upper.contains(classical))
    {
        PqStatus::Vulnerable
    } else {
        PqStatus::Unknown
    }
}

fn key_status(algorithm: &str) -> PqStatus {
    if is_pq_key(algorithm) {
        PqStatus::PostQuantum
    } else if is_classical_key(algorithm) {
        PqStatus::Vulnerable
    } else {
        PqStatus::Unknown
    }
}

/// Authentication status over every certificate's key and, unless self-signed,
/// its signature.
fn authentication_status(chain: &[CertDetails]) -> (PqStatus, String) {
    if chain.is_empty() {
        return (PqStatus::Unknown, "No certificate chain".to_string());
    }

    let mut all_pq = true;
    let mut any_classical = false;
    let mut classical_signatures: Vec<&str> = Vec::new();
    for cert in chain {
        let key = key_status(&cert.public_key_algorithm);
        all_pq &= key == PqStatus::PostQuantum;
        any_classical |= key == PqStatus::Vulnerable;

        if !is_self_signed(cert) {
            let signature = signature_status(&cert.signature_algorithm);
            all_pq &= signature == PqStatus::PostQuantum;
            if signature == PqStatus::Vulnerable {
                any_classical = true;
                if !classical_signatures.contains(&cert.signature_algorithm.as_str()) {
                    classical_signatures.push(&cert.signature_algorithm);
                }
            }
        }
    }

    let status = if any_classical {
        PqStatus::Vulnerable
    } else if all_pq {
        PqStatus::PostQuantum
    } else {
        PqStatus::Unknown
    };

    let leaf = &chain[0];
    let algorithm = if leaf.public_key_algorithm.is_empty() {
        "Unknown"
    } else {
        leaf.public_key_algorithm.as_str()
    };
    let curve = if algorithm == "EC" {
        leaf.public_key_curve.as_deref()
    } else {
        None
    };
    // EPV-ADR-018: an EC key is named by its curve, not its bit size.
    let mut detail = if let Some(curve) = curve {
        format!("{algorithm} {curve}")
    } else if leaf.public_key_bits > 0 {
        format!("{algorithm} {}", leaf.public_key_bits)
    } else {
        algorithm.to_string()
    };
    if !classical_signatures.is_empty() {
        detail.push_str("; chain signed with ");
        detail.push_str(&classical_signatures.join(", "));
    }
    (status, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CertDetails, CertValidation, CipherInfo, FindingCategory, FindingSeverity,
        KeyExchangeGroupProbe, PqStatus, RiskLevel, TlsVersionProbeResult, ValidationResult,
    };
    use FindingCategory::{Certificate, Cipher, KeyExchange, Protocol};
    use FindingSeverity::{Critical, Info, Warning};

    const HYBRID_GROUP: &str = "X25519MLKEM768";

    fn cert(
        common_name: &str,
        issuer: &str,
        signature: &str,
        algorithm: &str,
        bits: u32,
    ) -> CertDetails {
        CertDetails {
            common_name: common_name.to_string(),
            sans: Vec::new(),
            not_before: String::new(),
            not_after: String::new(),
            issuer: issuer.to_string(),
            signature_algorithm: signature.to_string(),
            public_key_bits: bits,
            public_key_algorithm: algorithm.to_string(),
            public_key_curve: None,
            serial_number: String::new(),
            sha1_fingerprint: String::new(),
            sha256_fingerprint: String::new(),
        }
    }

    fn ec_cert(common_name: &str, bits: u32, curve: Option<&str>) -> CertDetails {
        CertDetails {
            public_key_curve: curve.map(str::to_string),
            ..cert(common_name, "CA", "ecdsa-with-SHA384", "EC", bits)
        }
    }

    fn base_result(cipher: &str, bits: i32, protocol: &str) -> TlsCheckResult {
        TlsCheckResult {
            host: "example.test".to_string(),
            port: 443,
            cipher: CipherInfo {
                name: cipher.to_string(),
                bits,
                protocol: protocol.to_string(),
            },
            cert_chain: Vec::new(),
            cert_chain_pem: Vec::new(),
            version_support: Vec::new(),
            cipher_scan: Vec::new(),
            validation: None,
            chain_sent_out_of_order: false,
            key_exchange_group: None,
            pq_group_probes: Vec::new(),
            peer_temp_key_bits: None,
            assessment: CryptoAssessment::default(),
        }
    }

    /// A TLS 1.3 server that offers only TLS 1.3 and negotiated the hybrid group.
    fn modern_result() -> TlsCheckResult {
        let mut result = base_result("TLS_AES_256_GCM_SHA384", 256, "TLSv1.3");
        result.key_exchange_group = Some(HYBRID_GROUP.to_string());
        result.version_support = versions(false, false, false, true);
        result
    }

    fn versions(t10: bool, t11: bool, t12: bool, t13: bool) -> Vec<TlsVersionProbeResult> {
        [
            ("TLS 1.0", t10),
            ("TLS 1.1", t11),
            ("TLS 1.2", t12),
            ("TLS 1.3", t13),
        ]
        .into_iter()
        .map(|(label, supported)| TlsVersionProbeResult {
            label: label.to_string(),
            supported,
        })
        .collect()
    }

    fn summary(
        assessment: &CryptoAssessment,
    ) -> Vec<(&str, FindingSeverity, FindingCategory, &str)> {
        assessment
            .findings
            .iter()
            .map(|f| (f.code.as_str(), f.severity, f.category, f.subject.as_str()))
            .collect()
    }

    fn cipher_codes(name: &str, bits: i32) -> Vec<String> {
        let mut result = modern_result();
        result.cipher_scan = vec![crate::TlsCipherScanResult {
            protocol: "TLS 1.2".to_string(),
            tested_cipher_count: 1,
            supported_ciphers: vec![CipherInfo {
                name: name.to_string(),
                bits,
                protocol: "TLSv1.2".to_string(),
            }],
        }];
        assess(&result)
            .findings
            .into_iter()
            .filter(|f| f.category == Cipher)
            .map(|f| f.code)
            .collect()
    }

    // ---- EPV-REQ-001 AC-1 ----

    #[test]
    fn negotiated_3des_suite_is_weak_cbc_and_not_forward_secret() {
        let result = base_result("TLS_RSA_WITH_3DES_EDE_CBC_SHA", 112, "TLSv1.2");
        let assessment = assess(&result);
        assert_eq!(
            summary(&assessment),
            vec![
                (
                    "WEAK_CIPHER",
                    Critical,
                    Cipher,
                    "TLS_RSA_WITH_3DES_EDE_CBC_SHA (TLS 1.2)"
                ),
                ("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, "RSA"),
                ("NO_TLS13", Warning, Protocol, "TLS 1.3"),
                (
                    "CBC_MODE_CIPHER",
                    Warning,
                    Cipher,
                    "TLS_RSA_WITH_3DES_EDE_CBC_SHA (TLS 1.2)"
                ),
                (
                    "NO_FORWARD_SECRECY",
                    Warning,
                    Cipher,
                    "TLS_RSA_WITH_3DES_EDE_CBC_SHA (TLS 1.2)"
                ),
            ]
        );
    }

    #[test]
    fn cipher_classification_table() {
        let cases: &[(&str, i32, &[&str])] = &[
            (
                "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                112,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER", "NO_FORWARD_SECRECY"],
            ),
            (
                "DES-CBC3-SHA",
                112,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER", "NO_FORWARD_SECRECY"],
            ),
            (
                "EDH-RSA-DES-CBC3-SHA",
                112,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER"],
            ),
            (
                "EDH-RSA-DES-CBC-SHA",
                56,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER"],
            ),
            (
                "TLS_RSA_WITH_RC4_128_MD5",
                128,
                &["WEAK_CIPHER", "NO_FORWARD_SECRECY"],
            ),
            ("ECDHE-RSA-RC4-SHA", 128, &["WEAK_CIPHER"]),
            (
                "TLS_RSA_WITH_NULL_SHA",
                0,
                &["WEAK_CIPHER", "NO_FORWARD_SECRECY"],
            ),
            ("NULL-SHA256", 0, &["WEAK_CIPHER", "NO_FORWARD_SECRECY"]),
            ("EXP-RC4-MD5", 40, &["WEAK_CIPHER", "NO_FORWARD_SECRECY"]),
            (
                "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
                40,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER"],
            ),
            ("ADH-AES128-SHA", 128, &["WEAK_CIPHER", "CBC_MODE_CIPHER"]),
            ("AECDH-AES128-SHA", 128, &["WEAK_CIPHER", "CBC_MODE_CIPHER"]),
            (
                "TLS_DH_anon_WITH_AES_128_CBC_SHA",
                128,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER"],
            ),
            (
                "IDEA-CBC-SHA",
                128,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER", "NO_FORWARD_SECRECY"],
            ),
            (
                "RC2-CBC-MD5",
                128,
                &["WEAK_CIPHER", "CBC_MODE_CIPHER", "NO_FORWARD_SECRECY"],
            ),
            ("NULL-MD5", 0, &["WEAK_CIPHER", "NO_FORWARD_SECRECY"]),
            ("ADH-RC4-MD5", 128, &["WEAK_CIPHER"]),
            (
                "CAMELLIA128-SHA",
                128,
                &["CBC_MODE_CIPHER", "NO_FORWARD_SECRECY"],
            ),
            ("ECDHE-RSA-ARIA128-SHA", 128, &["CBC_MODE_CIPHER"]),
            ("ECDHE-RSA-AES128-GCM-SHA256", 64, &["WEAK_CIPHER"]),
            ("ECDHE-RSA-AES128-SHA", 128, &["CBC_MODE_CIPHER"]),
            (
                "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
                128,
                &["CBC_MODE_CIPHER"],
            ),
            ("DHE-RSA-AES256-SHA", 256, &["CBC_MODE_CIPHER"]),
            ("SEED-SHA", 128, &["CBC_MODE_CIPHER", "NO_FORWARD_SECRECY"]),
            ("AES128-GCM-SHA256", 128, &["NO_FORWARD_SECRECY"]),
            (
                "TLS_RSA_WITH_AES_256_GCM_SHA384",
                256,
                &["NO_FORWARD_SECRECY"],
            ),
            ("ECDHE-RSA-AES256-GCM-SHA384", 256, &[]),
            ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 256, &[]),
            ("ECDHE-ECDSA-CHACHA20-POLY1305", 256, &[]),
            ("TLS_AES_256_GCM_SHA384", 256, &[]),
            ("TLS_CHACHA20_POLY1305_SHA256", 256, &[]),
            ("TLS_AES_128_CCM_SHA256", 128, &[]),
            ("TLS_AES_128_CCM_8_SHA256", 128, &["TRUNCATED_TAG_CIPHER"]),
            ("ECDHE-ECDSA-AES128-CCM8", 128, &["TRUNCATED_TAG_CIPHER"]),
            (
                "tls_ecdhe_rsa_with_aes_128_cbc_sha",
                128,
                &["CBC_MODE_CIPHER"],
            ),
            ("Unknown", 0, &[]),
        ];
        for (name, bits, expected) in cases {
            assert_eq!(cipher_codes(name, *bits), *expected, "suite {name}");
        }
    }

    /// EPV-ADR-007: the exact CBC message.
    #[test]
    fn cbc_finding_message_is_exact() {
        let mut result = modern_result();
        result.cipher_scan = vec![crate::TlsCipherScanResult {
            protocol: "TLS 1.2".to_string(),
            tested_cipher_count: 1,
            supported_ciphers: vec![CipherInfo {
                name: "ECDHE-RSA-AES128-SHA".to_string(),
                bits: 128,
                protocol: "TLSv1.2".to_string(),
            }],
        }];
        let finding = assess(&result)
            .findings
            .into_iter()
            .find(|f| f.code == "CBC_MODE_CIPHER")
            .unwrap();
        assert_eq!(
            finding.message,
            "Cipher suite uses CBC mode; prefer an AEAD suite (GCM or ChaCha20-Poly1305)."
        );
    }

    #[test]
    fn suite_findings_are_deduplicated_across_negotiated_and_scan() {
        let mut result = base_result("ECDHE-RSA-AES128-SHA", 128, "TLSv1.2");
        result.key_exchange_group = Some("x25519".to_string());
        result.version_support = versions(true, true, true, false);
        let scanned = |protocol: &str| crate::TlsCipherScanResult {
            protocol: protocol.to_string(),
            tested_cipher_count: 2,
            supported_ciphers: vec![
                CipherInfo {
                    name: "ECDHE-RSA-AES128-SHA".to_string(),
                    bits: 128,
                    protocol: protocol.to_string(),
                },
                CipherInfo {
                    name: "AES128-SHA".to_string(),
                    bits: 128,
                    protocol: protocol.to_string(),
                },
            ],
        };
        result.cipher_scan = vec![scanned("TLS 1.0"), scanned("TLS 1.1")];
        let assessment = assess(&result);
        assert_eq!(
            summary(&assessment),
            vec![
                ("LEGACY_PROTOCOL", Critical, Protocol, "TLS 1.0"),
                ("LEGACY_PROTOCOL", Critical, Protocol, "TLS 1.1"),
                ("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, "x25519"),
                ("NO_TLS13", Warning, Protocol, "TLS 1.3"),
                (
                    "CBC_MODE_CIPHER",
                    Warning,
                    Cipher,
                    "ECDHE-RSA-AES128-SHA (TLS 1.2)"
                ),
                ("CBC_MODE_CIPHER", Warning, Cipher, "AES128-SHA (TLS 1.0)"),
                (
                    "NO_FORWARD_SECRECY",
                    Warning,
                    Cipher,
                    "AES128-SHA (TLS 1.0)"
                ),
            ]
        );
    }

    // ---- EPV-REQ-001 AC-2 ----

    #[test]
    fn tls10_supported_and_tls13_unsupported_yield_legacy_and_no_tls13() {
        let mut result = base_result("ECDHE-RSA-AES256-GCM-SHA384", 256, "TLSv1.2");
        result.key_exchange_group = Some(HYBRID_GROUP.to_string());
        result.version_support = versions(true, false, true, false);
        let assessment = assess(&result);
        assert_eq!(
            summary(&assessment),
            vec![
                ("LEGACY_PROTOCOL", Critical, Protocol, "TLS 1.0"),
                ("NO_TLS13", Warning, Protocol, "TLS 1.3"),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
        assert_eq!(
            assessment.findings[1].message,
            "TLS 1.3 is not supported; post-quantum hybrid key exchange requires TLS 1.3."
        );
    }

    #[test]
    fn legacy_protocol_from_negotiated_version_when_no_probe() {
        for (negotiated, subject) in [
            ("SSLv3", "SSL 3.0"),
            ("TLSv1", "TLS 1.0"),
            ("TLSv1.1", "TLS 1.1"),
        ] {
            let mut result = base_result("ECDHE-RSA-AES256-GCM-SHA384", 256, negotiated);
            result.key_exchange_group = Some(HYBRID_GROUP.to_string());
            let assessment = assess(&result);
            let legacy: Vec<_> = summary(&assessment)
                .into_iter()
                .filter(|f| f.0 == "LEGACY_PROTOCOL")
                .collect();
            assert_eq!(
                legacy,
                vec![("LEGACY_PROTOCOL", Critical, Protocol, subject)],
                "negotiated {negotiated}"
            );
        }
    }

    #[test]
    fn modern_tls13_only_server_has_no_protocol_findings() {
        let assessment = assess(&modern_result());
        assert_eq!(
            summary(&assessment),
            vec![("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP)]
        );
    }

    #[test]
    fn no_tls13_from_negotiated_protocol_when_no_probe() {
        let mut result = base_result("ECDHE-RSA-AES256-GCM-SHA384", 256, "TLSv1.2");
        result.key_exchange_group = Some(HYBRID_GROUP.to_string());
        assert_eq!(
            summary(&assess(&result)),
            vec![
                ("NO_TLS13", Warning, Protocol, "TLS 1.3"),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
    }

    // ---- EPV-REQ-001 AC-4 and certificate rules ----

    #[test]
    fn weak_rsa_key_with_sha1_signature_is_critical() {
        let mut result = modern_result();
        result.cert_chain = vec![cert(
            "leaf.example.com",
            "Some CA",
            "sha1WithRSAEncryption",
            "RSA",
            1024,
        )];
        assert_eq!(
            summary(&assess(&result)),
            vec![
                (
                    "WEAK_RSA_KEY",
                    Critical,
                    Certificate,
                    "leaf leaf.example.com"
                ),
                (
                    "WEAK_SIGNATURE",
                    Critical,
                    Certificate,
                    "leaf leaf.example.com"
                ),
                (
                    "RSA_EC_CERTIFICATE_KEY",
                    Critical,
                    Certificate,
                    "leaf leaf.example.com"
                ),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
    }

    #[test]
    fn weak_signature_exempts_self_signed_root_and_names_positions() {
        let mut result = modern_result();
        result.cert_chain = vec![
            cert(
                "leaf.example.com",
                "Issuing CA",
                "sha256WithRSAEncryption",
                "RSA",
                2048,
            ),
            cert(
                "Issuing CA",
                "Root CA",
                "sha1WithRSAEncryption",
                "RSA",
                2048,
            ),
            cert("Root CA", "Root CA", "sha1WithRSAEncryption", "RSA", 4096),
        ];
        // EPV-ADR-002: RSA >= 2048 is the interim tier (Warning), not Critical.
        assert_eq!(
            summary(&assess(&result)),
            vec![
                (
                    "WEAK_SIGNATURE",
                    Critical,
                    Certificate,
                    "intermediate 1 Issuing CA"
                ),
                (
                    "INTERIM_CERTIFICATE_KEY",
                    Warning,
                    Certificate,
                    "leaf leaf.example.com"
                ),
                (
                    "INTERIM_CERTIFICATE_KEY",
                    Warning,
                    Certificate,
                    "intermediate 1 Issuing CA"
                ),
                (
                    "INTERIM_CERTIFICATE_KEY",
                    Warning,
                    Certificate,
                    "root Root CA"
                ),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
    }

    #[test]
    fn md5_md2_md4_signatures_are_weak_case_insensitively() {
        for signature in [
            "md5WithRSAEncryption",
            "MD2withRSA",
            "md4WithRSAEncryption",
            "ecdsa-with-SHA1",
        ] {
            let mut result = modern_result();
            result.cert_chain = vec![cert("leaf", "CA", signature, "RSA", 2048)];
            let codes: Vec<_> = assess(&result)
                .findings
                .into_iter()
                .map(|f| f.code)
                .collect();
            assert_eq!(
                codes,
                // EPV-ADR-002: RSA-2048 is INTERIM_CERTIFICATE_KEY (Warning).
                vec![
                    "WEAK_SIGNATURE",
                    "INTERIM_CERTIFICATE_KEY",
                    "PQ_KEY_EXCHANGE"
                ],
                "signature {signature}"
            );
        }
    }

    #[test]
    fn weak_ec_dsa_and_eddsa_keys() {
        let mut result = modern_result();
        result.cert_chain = vec![
            cert("ec192", "CA", "ecdsa-with-SHA256", "EC", 192),
            ec_cert("ec256", 256, Some("P-256")),
            cert("dsa", "CA", "dsa_with_SHA256", "DSA", 2048),
            cert("ed", "CA", "ED25519", "Ed25519", 253),
            cert("pss1024", "CA", "RSASSA-PSS", "RSA-PSS", 1024),
        ];
        assert_eq!(
            summary(&assess(&result)),
            vec![
                ("WEAK_EC_KEY", Critical, Certificate, "leaf ec192"),
                (
                    "RSA_EC_CERTIFICATE_KEY",
                    Critical,
                    Certificate,
                    "leaf ec192"
                ),
                (
                    "RSA_EC_CERTIFICATE_KEY",
                    Critical,
                    Certificate,
                    "intermediate 1 ec256"
                ),
                ("DSA_KEY", Critical, Certificate, "intermediate 2 dsa"),
                (
                    "RSA_EC_CERTIFICATE_KEY",
                    Critical,
                    Certificate,
                    "intermediate 2 dsa"
                ),
                (
                    "RSA_EC_CERTIFICATE_KEY",
                    Critical,
                    Certificate,
                    "intermediate 3 ed"
                ),
                (
                    "WEAK_RSA_KEY",
                    Critical,
                    Certificate,
                    "intermediate 4 pss1024"
                ),
                (
                    "RSA_EC_CERTIFICATE_KEY",
                    Critical,
                    Certificate,
                    "intermediate 4 pss1024"
                ),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
    }

    /// EPV-ADR-024: a negotiated TLS 1.3 session proves support even if the
    /// version probe said otherwise.
    #[test]
    fn negotiated_tls13_overrides_a_failed_tls13_probe() {
        let mut result = modern_result();
        result.version_support = versions(false, false, false, false);
        let assessment = assess(&result);
        assert!(!assessment.findings.iter().any(|f| f.code == "NO_TLS13"));

        // Negotiated TLS 1.2 with the same probe result still warns.
        result.cipher.protocol = "TLSv1.2".to_string();
        assert!(
            assess(&result)
                .findings
                .iter()
                .any(|f| f.code == "NO_TLS13")
        );
    }

    /// EPV-ADR-031: the Negotiated Connection line for a groupless connection.
    #[test]
    fn negotiated_key_exchange_text_covers_group_dhe_rsa_and_unknown() {
        let cases = [
            // (suite, protocol, group, peer bits, expected)
            (
                "TLS_AES_256_GCM_SHA384",
                "TLSv1.3",
                Some("X25519"),
                None,
                "X25519",
            ),
            (
                "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLSv1.2",
                None,
                Some(2048),
                "DHE 2048",
            ),
            (
                "DHE-RSA-AES128-GCM-SHA256",
                "TLSv1.2",
                None,
                Some(3072),
                "DHE 3072",
            ),
            (
                "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLSv1.2",
                None,
                None,
                "Unknown",
            ),
            ("TLS_RSA_WITH_AES_128_CBC_SHA", "TLSv1.2", None, None, "RSA"),
            ("AES128-SHA", "TLSv1.2", None, Some(4096), "RSA"),
            (
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLSv1.2",
                None,
                Some(256),
                "Unknown",
            ),
            ("TLS_AES_256_GCM_SHA384", "TLSv1.3", None, None, "Unknown"),
            ("Unknown", "TLSv1.2", None, None, "Unknown"),
        ];
        for (suite, protocol, group, bits, expected) in cases {
            let mut result = base_result(suite, 128, protocol);
            result.key_exchange_group = group.map(str::to_string);
            result.peer_temp_key_bits = bits;
            assert_eq!(
                negotiated_key_exchange(&result),
                expected,
                "{suite} {bits:?}"
            );
            assert_eq!(assess(&result).pq.negotiated_key_exchange, expected);
        }
    }

    /// EPV-ADR-026: finding subjects name protocols `SSL 3.0`..`TLS 1.3`, not
    /// OpenSSL's `SSLv3`/`TLSv1.2` strings.
    #[test]
    fn negotiated_suite_subjects_use_normalised_protocol_labels() {
        for (openssl, label) in [
            ("SSLv3", "SSL 3.0"),
            ("TLSv1", "TLS 1.0"),
            ("TLSv1.0", "TLS 1.0"),
            ("TLSv1.1", "TLS 1.1"),
            ("TLSv1.2", "TLS 1.2"),
            ("TLSv1.3", "TLS 1.3"),
            ("QUIC", "QUIC"),
        ] {
            let mut result = modern_result();
            result.cipher = CipherInfo {
                name: "ECDHE-RSA-AES128-SHA".to_string(),
                bits: 128,
                protocol: openssl.to_string(),
            };
            let subjects: Vec<String> = assess(&result)
                .findings
                .into_iter()
                .filter(|f| f.code == "CBC_MODE_CIPHER")
                .map(|f| f.subject)
                .collect();
            assert_eq!(
                subjects,
                vec![format!("ECDHE-RSA-AES128-SHA ({label})")],
                "{openssl}"
            );
        }
    }

    // ---- EPV-REQ-002 key exchange ----

    #[test]
    fn hybrid_group_is_hybrid_without_classical_finding() {
        let assessment = assess(&modern_result());
        assert_eq!(assessment.pq.key_exchange, PqStatus::Hybrid);
        assert_eq!(assessment.pq.key_exchange_detail, HYBRID_GROUP);
        assert!(
            !assessment
                .findings
                .iter()
                .any(|f| f.code == "CLASSICAL_KEY_EXCHANGE")
        );
    }

    #[test]
    fn x25519_is_vulnerable_with_critical_classical_finding() {
        let mut result = modern_result();
        result.key_exchange_group = Some("x25519".to_string());
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable);
        assert_eq!(assessment.pq.key_exchange_detail, "x25519");
        assert_eq!(
            summary(&assessment),
            vec![("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, "x25519")]
        );
    }

    #[test]
    fn group_status_table() {
        let cases = [
            ("X25519MLKEM768", PqStatus::Hybrid),
            ("SecP256r1MLKEM768", PqStatus::Hybrid),
            ("SecP384r1MLKEM1024", PqStatus::Hybrid),
            ("x25519mlkem768", PqStatus::Hybrid),
            ("MLKEM512", PqStatus::PostQuantum),
            ("MLKEM768", PqStatus::PostQuantum),
            ("MLKEM1024", PqStatus::PostQuantum),
            ("x25519", PqStatus::Vulnerable),
            ("x448", PqStatus::Vulnerable),
            ("secp256r1", PqStatus::Vulnerable),
            ("prime256v1", PqStatus::Vulnerable),
            ("secp384r1", PqStatus::Vulnerable),
            ("brainpoolP256r1", PqStatus::Vulnerable),
            ("ffdhe2048", PqStatus::Vulnerable),
        ];
        for (group, expected) in cases {
            let mut result = modern_result();
            result.key_exchange_group = Some(group.to_string());
            assert_eq!(assess(&result).pq.key_exchange, expected, "group {group}");
        }
    }

    #[test]
    fn pure_mlkem_emits_pq_key_exchange_info() {
        let mut result = modern_result();
        result.key_exchange_group = Some("MLKEM768".to_string());
        assert_eq!(
            summary(&assess(&result)),
            vec![("PQ_KEY_EXCHANGE", Info, KeyExchange, "MLKEM768")]
        );
    }

    #[test]
    fn missing_group_on_tls13_is_unknown_warning() {
        let mut result = modern_result();
        result.key_exchange_group = None;
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::Unknown);
        assert_eq!(assessment.pq.key_exchange_detail, "none");
        assert_eq!(
            summary(&assessment),
            vec![("KEY_EXCHANGE_UNKNOWN", Warning, KeyExchange, "key exchange")]
        );
    }

    #[test]
    fn missing_group_on_tls12_suite_names_key_exchange_from_suite() {
        let cases = [
            ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE"),
            ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE"),
            ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE"),
            ("DHE-RSA-AES128-GCM-SHA256", "DHE"),
            ("EDH-RSA-DES-CBC3-SHA", "DHE"),
            ("TLS_RSA_WITH_AES_128_GCM_SHA256", "RSA"),
            ("AES128-GCM-SHA256", "RSA"),
        ];
        for (suite, kind) in cases {
            let mut result = base_result(suite, 128, "TLSv1.2");
            result.version_support = versions(false, false, true, true);
            let assessment = assess(&result);
            assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable, "{suite}");
            assert_eq!(
                assessment.pq.key_exchange_detail,
                format!("none ({kind} key exchange)"),
                "{suite}"
            );
            let kx: Vec<_> = summary(&assessment)
                .into_iter()
                .filter(|f| f.2 == KeyExchange)
                .collect();
            assert_eq!(
                kx,
                vec![("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, kind)],
                "{suite}"
            );
        }
    }

    /// EPV-ADR-025: groupless TLS 1.2 DHE is tiered by the server's DH size.
    #[test]
    fn groupless_dhe_is_tiered_by_peer_temp_key_bits() {
        let cases = [
            (Some(3072), "INTERIM_KEY_EXCHANGE", Warning, "DHE 3072"),
            (Some(4096), "INTERIM_KEY_EXCHANGE", Warning, "DHE 4096"),
            (Some(2048), "CLASSICAL_KEY_EXCHANGE", Critical, "DHE 2048"),
            (Some(1024), "CLASSICAL_KEY_EXCHANGE", Critical, "DHE 1024"),
            (
                None,
                "CLASSICAL_KEY_EXCHANGE",
                Critical,
                "none (DHE key exchange)",
            ),
        ];
        for (bits, code, severity, detail) in cases {
            let mut result = base_result("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 128, "TLSv1.2");
            result.version_support = versions(false, false, true, true);
            result.peer_temp_key_bits = bits;
            let assessment = assess(&result);
            assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable, "{bits:?}");
            assert_eq!(assessment.pq.key_exchange_detail, detail, "{bits:?}");
            let kx: Vec<_> = summary(&assessment)
                .into_iter()
                .filter(|f| f.2 == KeyExchange)
                .collect();
            assert_eq!(kx, vec![(code, severity, KeyExchange, "DHE")], "{bits:?}");
        }
    }

    /// EPV-ADR-025: the size only tiers DHE; ECDHE and static RSA are unchanged.
    #[test]
    fn peer_temp_key_bits_does_not_tier_ecdhe_or_rsa_key_exchange() {
        for (suite, kind) in [
            ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE"),
            ("TLS_RSA_WITH_AES_128_GCM_SHA256", "RSA"),
        ] {
            let mut result = base_result(suite, 128, "TLSv1.2");
            result.version_support = versions(false, false, true, true);
            result.peer_temp_key_bits = Some(4096);
            let assessment = assess(&result);
            assert_eq!(
                assessment.pq.key_exchange_detail,
                format!("none ({kind} key exchange)")
            );
            assert!(
                summary(&assessment).contains(&(
                    "CLASSICAL_KEY_EXCHANGE",
                    Critical,
                    KeyExchange,
                    kind
                )),
                "{suite}"
            );
        }
    }

    fn probe(group: &str, supported: bool) -> KeyExchangeGroupProbe {
        KeyExchangeGroupProbe {
            group: group.to_string(),
            supported,
        }
    }

    /// EPV-ADR-022: the negotiated group governs status; probe-accepted PQ groups
    /// are capability, kept in the detail and named in the tier finding.
    #[test]
    fn negotiated_classical_group_governs_status_over_accepted_pq_probes() {
        let mut result = modern_result();
        result.key_exchange_group = Some("x25519".to_string());
        result.pq_group_probes = vec![
            probe(HYBRID_GROUP, true),
            probe("SecP256r1MLKEM768", false),
            probe("MLKEM768", false),
        ];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable);
        assert_eq!(
            assessment.pq.key_exchange_detail,
            "x25519; server also accepts X25519MLKEM768"
        );
        assert_eq!(
            summary(&assessment),
            vec![("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, "x25519")]
        );
        assert!(
            assessment.findings[0].message.ends_with(
                "the server accepts X25519MLKEM768 but selected x25519 for a client offering both."
            ),
            "{}",
            assessment.findings[0].message
        );
        assert_eq!(assessment.risk.level, RiskLevel::AtRisk);
        assert!(!assessment.pq.pq_safe);

        // A pure ML-KEM probe is capability too; the status stays classical.
        result.pq_group_probes = vec![probe(HYBRID_GROUP, true), probe("MLKEM768", true)];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable);
        assert_eq!(
            assessment.pq.key_exchange_detail,
            "x25519; server also accepts X25519MLKEM768, MLKEM768"
        );
        assert_eq!(
            summary(&assessment),
            vec![("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, "x25519")]
        );
        assert!(
            assessment.findings[0]
                .message
                .ends_with("the server accepts X25519MLKEM768, MLKEM768 but selected x25519 for a client offering both."),
            "{}",
            assessment.findings[0].message
        );
    }

    #[test]
    fn negotiated_interim_group_stays_interim_when_pq_probe_accepted() {
        let mut result = modern_result();
        result.key_exchange_group = Some("secp384r1".to_string());
        result.pq_group_probes = vec![probe(HYBRID_GROUP, true)];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable);
        assert_eq!(
            summary(&assessment),
            vec![("INTERIM_KEY_EXCHANGE", Warning, KeyExchange, "secp384r1")]
        );
        assert!(
            assessment.findings[0].message.ends_with(
                "the server accepts X25519MLKEM768 but selected secp384r1 for a client offering both."
            ),
            "{}",
            assessment.findings[0].message
        );
        assert_eq!(assessment.risk.level, RiskLevel::Interim);
    }

    #[test]
    fn classical_group_without_pq_probe_has_no_selected_suffix() {
        let mut result = modern_result();
        result.key_exchange_group = Some("x25519".to_string());
        result.pq_group_probes = vec![probe(HYBRID_GROUP, false)];
        let assessment = assess(&result);
        assert!(!assessment.findings[0].message.contains("selected"));
    }

    #[test]
    fn groupless_key_exchange_keeps_best_of_probe_rule() {
        let mut result = modern_result();
        result.key_exchange_group = None;
        result.pq_group_probes = vec![probe(HYBRID_GROUP, true), probe("MLKEM768", true)];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::PostQuantum);
        assert_eq!(
            assessment.pq.key_exchange_detail,
            "none; server also accepts X25519MLKEM768, MLKEM768"
        );
        assert_eq!(
            summary(&assessment),
            vec![(
                "PQ_KEY_EXCHANGE",
                Info,
                KeyExchange,
                "X25519MLKEM768, MLKEM768"
            )]
        );
    }

    #[test]
    fn negotiated_hybrid_with_accepted_probes_still_reports_pq_key_exchange() {
        let mut result = modern_result();
        result.pq_group_probes = vec![probe(HYBRID_GROUP, true), probe("SecP384r1MLKEM1024", true)];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::Hybrid);
        assert_eq!(
            summary(&assessment),
            vec![(
                "PQ_KEY_EXCHANGE",
                Info,
                KeyExchange,
                "X25519MLKEM768, SecP384r1MLKEM1024"
            )]
        );
        assert!(assessment.findings[0].message.contains("CNSA 2.0 grade"));
    }

    #[test]
    fn negotiated_group_is_not_repeated_as_also_accepted() {
        let mut result = modern_result();
        result.pq_group_probes = vec![
            KeyExchangeGroupProbe {
                group: HYBRID_GROUP.to_string(),
                supported: true,
            },
            KeyExchangeGroupProbe {
                group: "MLKEM768".to_string(),
                supported: false,
            },
        ];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange_detail, HYBRID_GROUP);
        assert_eq!(
            summary(&assessment),
            vec![("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP)]
        );
    }

    #[test]
    fn unsupported_probes_do_not_change_classical_status() {
        let mut result = modern_result();
        result.key_exchange_group = Some("x25519".to_string());
        result.pq_group_probes = vec![KeyExchangeGroupProbe {
            group: HYBRID_GROUP.to_string(),
            supported: false,
        }];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable);
        assert_eq!(assessment.pq.key_exchange_detail, "x25519");
    }

    // ---- EPV-REQ-002 authentication and pq_safe ----

    #[test]
    fn rsa_and_ec_chain_is_vulnerable_not_pq_safe() {
        let mut result = modern_result();
        result.cert_chain = vec![
            CertDetails {
                public_key_curve: Some("P-256".to_string()),
                ..cert(
                    "leaf.example.com",
                    "Issuing CA",
                    "ecdsa-with-SHA256",
                    "EC",
                    256,
                )
            },
            cert(
                "Issuing CA",
                "Root CA",
                "sha256WithRSAEncryption",
                "RSA",
                2048,
            ),
            cert("Root CA", "Root CA", "sha256WithRSAEncryption", "RSA", 4096),
        ];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.authentication, PqStatus::Vulnerable);
        assert_eq!(
            assessment.pq.authentication_detail,
            "EC P-256; chain signed with ecdsa-with-SHA256, sha256WithRSAEncryption"
        );
        assert!(!assessment.pq.pq_safe);
        // EPV-ADR-002: the P-256 leaf stays Critical; RSA-2048/4096 CAs are interim.
        assert_eq!(
            summary(&assessment),
            vec![
                (
                    "RSA_EC_CERTIFICATE_KEY",
                    Critical,
                    Certificate,
                    "leaf leaf.example.com"
                ),
                (
                    "INTERIM_CERTIFICATE_KEY",
                    Warning,
                    Certificate,
                    "intermediate 1 Issuing CA"
                ),
                (
                    "INTERIM_CERTIFICATE_KEY",
                    Warning,
                    Certificate,
                    "root Root CA"
                ),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
    }

    /// EPV-ADR-018: an EC key without a known curve falls back to its bit size.
    #[test]
    fn ec_authentication_detail_falls_back_to_bits_without_a_curve() {
        let mut result = modern_result();
        result.cert_chain = vec![cert("leaf", "leaf", "ecdsa-with-SHA256", "EC", 256)];
        assert_eq!(assess(&result).pq.authentication_detail, "EC 256");
    }

    #[test]
    fn all_ml_dsa_chain_with_hybrid_key_exchange_is_pq_safe() {
        let mut result = modern_result();
        result.cert_chain = vec![
            cert("leaf.example.com", "PQ CA", "ML-DSA-65", "ML-DSA-65", 0),
            cert("PQ CA", "PQ Root", "ML-DSA-87", "ML-DSA-87", 0),
            cert(
                "PQ Root",
                "PQ Root",
                "SLH-DSA-SHA2-128s",
                "SLH-DSA-SHA2-128s",
                0,
            ),
        ];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.authentication, PqStatus::PostQuantum);
        assert_eq!(assessment.pq.authentication_detail, "ML-DSA-65");
        assert_eq!(assessment.pq.key_exchange, PqStatus::Hybrid);
        assert!(assessment.pq.pq_safe);
        assert_eq!(
            summary(&assessment),
            vec![("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP)]
        );
    }

    #[test]
    fn pq_authentication_with_classical_key_exchange_is_not_pq_safe() {
        let mut result = modern_result();
        result.key_exchange_group = Some("x25519".to_string());
        result.cert_chain = vec![cert("leaf", "leaf", "ML-DSA-44", "ML-DSA-44", 0)];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.authentication, PqStatus::PostQuantum);
        assert!(!assessment.pq.pq_safe);
    }

    #[test]
    fn pq_key_with_classical_signature_is_vulnerable() {
        let mut result = modern_result();
        result.cert_chain = vec![cert(
            "leaf",
            "RSA CA",
            "sha256WithRSAEncryption",
            "ML-DSA-65",
            0,
        )];
        let assessment = assess(&result);
        assert_eq!(assessment.pq.authentication, PqStatus::Vulnerable);
        assert_eq!(
            assessment.pq.authentication_detail,
            "ML-DSA-65; chain signed with sha256WithRSAEncryption"
        );
        assert!(!assessment.pq.pq_safe);
    }

    #[test]
    fn empty_chain_authentication_is_unknown() {
        let assessment = assess(&modern_result());
        assert_eq!(assessment.pq.authentication, PqStatus::Unknown);
        assert!(!assessment.pq.pq_safe);
    }

    #[test]
    fn unrecognised_algorithm_authentication_is_unknown() {
        let mut result = modern_result();
        result.cert_chain = vec![cert("leaf", "leaf", "composite-sig", "Unknown", 0)];
        assert_eq!(assess(&result).pq.authentication, PqStatus::Unknown);
    }

    #[test]
    fn assess_ignores_existing_assessment_field() {
        let clean = modern_result();
        let mut stale = modern_result();
        stale.assessment.pq.pq_safe = true;
        stale.assessment.findings.push(crate::SecurityFinding {
            code: "WEAK_CIPHER".to_string(),
            severity: Critical,
            category: Cipher,
            subject: "stale".to_string(),
            message: String::new(),
        });
        assert_eq!(assess(&clean), assess(&stale));
    }

    #[test]
    fn findings_sort_severity_then_category_then_insertion() {
        let mut result = base_result("TLS_RSA_WITH_AES_128_CBC_SHA", 128, "TLSv1.2");
        result.key_exchange_group = None;
        result.version_support = versions(true, true, true, false);
        result.cert_chain = vec![cert("leaf", "CA", "sha1WithRSAEncryption", "RSA", 1024)];
        let assessment = assess(&result);
        let order: Vec<_> = assessment
            .findings
            .iter()
            .map(|f| (f.severity, f.category, f.code.as_str()))
            .collect();
        assert_eq!(
            order,
            vec![
                (Critical, Protocol, "LEGACY_PROTOCOL"),
                (Critical, Protocol, "LEGACY_PROTOCOL"),
                (Critical, KeyExchange, "CLASSICAL_KEY_EXCHANGE"),
                (Critical, Certificate, "WEAK_RSA_KEY"),
                (Critical, Certificate, "WEAK_SIGNATURE"),
                (Critical, Certificate, "RSA_EC_CERTIFICATE_KEY"),
                (Warning, Protocol, "NO_TLS13"),
                (Warning, Cipher, "CBC_MODE_CIPHER"),
                (Warning, Cipher, "NO_FORWARD_SECRECY"),
            ]
        );
    }

    // ---- EPV-REQ-003 / EPV-SPEC-002 ----

    fn failed(message: &str) -> Option<ValidationResult> {
        Some(ValidationResult {
            passed: false,
            message: message.to_string(),
        })
    }

    fn passed(message: &str) -> Option<ValidationResult> {
        Some(ValidationResult {
            passed: true,
            message: message.to_string(),
        })
    }

    fn only_cert(cert: CertDetails) -> CryptoAssessment {
        let mut result = modern_result();
        result.cert_chain = vec![cert];
        assess(&result)
    }

    /// EPV-REQ-003 AC-1.
    #[test]
    fn x25519_key_exchange_is_at_risk_with_classical_reason() {
        let mut result = modern_result();
        result.key_exchange_group = Some("x25519".to_string());
        let risk = assess(&result).risk;
        assert_eq!(
            risk,
            EndpointRisk {
                level: RiskLevel::AtRisk,
                at_risk: true,
                reasons: vec!["CLASSICAL_KEY_EXCHANGE x25519".to_string()],
            }
        );
    }

    /// EPV-REQ-003 AC-2.
    #[test]
    fn hybrid_tls13_with_rsa_3072_and_4096_chain_is_interim() {
        let mut result = modern_result();
        result.cert_chain = vec![
            cert(
                "leaf.example.com",
                "Issuing CA",
                "sha384WithRSAEncryption",
                "RSA",
                3072,
            ),
            cert(
                "Issuing CA",
                "Root CA",
                "sha384WithRSAEncryption",
                "RSA",
                4096,
            ),
        ];
        let assessment = assess(&result);
        assert_eq!(
            summary(&assessment),
            vec![
                (
                    "INTERIM_CERTIFICATE_KEY",
                    Warning,
                    Certificate,
                    "leaf leaf.example.com"
                ),
                (
                    "INTERIM_CERTIFICATE_KEY",
                    Warning,
                    Certificate,
                    "intermediate 1 Issuing CA"
                ),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
        assert_eq!(
            assessment.risk,
            EndpointRisk {
                level: RiskLevel::Interim,
                at_risk: false,
                reasons: vec![
                    "INTERIM_CERTIFICATE_KEY leaf leaf.example.com".to_string(),
                    "INTERIM_CERTIFICATE_KEY intermediate 1 Issuing CA".to_string(),
                ],
            }
        );
    }

    /// EPV-REQ-003 AC-3.
    #[test]
    fn hybrid_tls13_with_all_ml_dsa_chain_and_passing_validation_is_not_at_risk() {
        let mut result = modern_result();
        result.cert_chain = vec![
            cert("leaf.example.com", "PQ CA", "ML-DSA-87", "ML-DSA-87", 0),
            cert("PQ CA", "PQ CA", "ML-DSA-87", "ML-DSA-87", 0),
        ];
        result.validation = Some(CertValidation {
            hostname_match: passed("matches SAN"),
            expiry_check: passed("valid until later"),
            chain_valid: passed("chain verified against system trust store"),
        });
        let assessment = assess(&result);
        assert_eq!(
            summary(&assessment),
            vec![("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP)]
        );
        assert_eq!(
            assessment.risk,
            EndpointRisk {
                level: RiskLevel::NotAtRisk,
                at_risk: false,
                reasons: Vec::new(),
            }
        );
    }

    /// EPV-REQ-003 AC-4, EPV-ADR-002.
    #[test]
    fn ec_certificate_key_is_tiered_by_curve() {
        let cases: &[(Option<&str>, &str, FindingSeverity)] = &[
            (Some("P-256"), "RSA_EC_CERTIFICATE_KEY", Critical),
            (Some("P-384"), "INTERIM_CERTIFICATE_KEY", Warning),
            (Some("P-521"), "INTERIM_CERTIFICATE_KEY", Warning),
            (Some("brainpoolP384r1"), "RSA_EC_CERTIFICATE_KEY", Critical),
            (Some("secp256k1"), "RSA_EC_CERTIFICATE_KEY", Critical),
            (None, "RSA_EC_CERTIFICATE_KEY", Critical),
        ];
        for (curve, code, severity) in cases {
            let assessment = only_cert(ec_cert("ec", 384, *curve));
            let cert_findings: Vec<_> = summary(&assessment)
                .into_iter()
                .filter(|f| f.2 == Certificate)
                .collect();
            assert_eq!(
                cert_findings,
                vec![(*code, *severity, Certificate, "leaf ec")],
                "curve {curve:?}"
            );
        }
    }

    #[test]
    fn dsa_and_eddsa_certificate_keys_stay_critical() {
        for (algorithm, bits) in [("DSA", 2048), ("Ed25519", 253), ("Ed448", 456)] {
            let assessment = only_cert(cert("k", "CA", "sig", algorithm, bits));
            let codes: Vec<_> = summary(&assessment)
                .into_iter()
                .filter(|f| f.2 == Certificate)
                .map(|f| (f.0, f.1))
                .collect();
            let mut expected = vec![("RSA_EC_CERTIFICATE_KEY", Critical)];
            if algorithm == "DSA" {
                expected.insert(0, ("DSA_KEY", Critical));
            }
            assert_eq!(codes, expected, "{algorithm}");
        }
    }

    #[test]
    fn rsa_certificate_key_tiers_and_messages() {
        let cases: &[(&str, u32, FindingSeverity, &str)] = &[
            (
                "RSA",
                2048,
                Warning,
                "Certificate key is RSA 2048, the legacy minimum; RSA-3072 or P-384 is the interim floor. Not post-quantum safe; plan migration to ML-DSA.",
            ),
            (
                "RSA",
                3072,
                Warning,
                "Certificate key is RSA 3072, an interim stopgap that is not post-quantum safe; plan migration to ML-DSA.",
            ),
            (
                "RSA-PSS",
                4096,
                Warning,
                "Certificate key is RSA-PSS 4096, an interim stopgap that is not post-quantum safe; plan migration to ML-DSA.",
            ),
        ];
        for (algorithm, bits, severity, message) in cases {
            let assessment = only_cert(cert(
                "rsa",
                "CA",
                "sha256WithRSAEncryption",
                algorithm,
                *bits,
            ));
            let found: Vec<_> = assessment
                .findings
                .iter()
                .filter(|f| f.code == "INTERIM_CERTIFICATE_KEY")
                .collect();
            assert_eq!(found.len(), 1, "{algorithm} {bits}");
            assert_eq!(found[0].severity, *severity);
            assert_eq!(found[0].category, Certificate);
            assert_eq!(found[0].subject, "leaf rsa");
            assert_eq!(found[0].message, *message, "{algorithm} {bits}");
            assert!(
                !assessment
                    .findings
                    .iter()
                    .any(|f| f.code == "RSA_EC_CERTIFICATE_KEY")
            );
        }
    }

    #[test]
    fn ec_certificate_key_messages_are_exact() {
        let interim = only_cert(ec_cert("ec", 384, Some("P-384")));
        let found = interim
            .findings
            .iter()
            .find(|f| f.code == "INTERIM_CERTIFICATE_KEY")
            .unwrap();
        assert_eq!(
            found.message,
            "Certificate key is EC P-384, an interim stopgap that is not post-quantum safe; plan migration to ML-DSA."
        );
        let critical = only_cert(ec_cert("ec", 256, Some("P-256")));
        let found = critical
            .findings
            .iter()
            .find(|f| f.code == "RSA_EC_CERTIFICATE_KEY")
            .unwrap();
        assert_eq!(
            found.message,
            "Certificate key is EC P-256, which is not post-quantum safe and outside the interim tier (P-384, P-521)."
        );
    }

    #[test]
    fn weak_ec_key_also_gets_the_critical_certificate_key_finding() {
        let assessment = only_cert(ec_cert("ec", 224, Some("secp224r1")));
        let codes: Vec<_> = summary(&assessment)
            .into_iter()
            .filter(|f| f.2 == Certificate)
            .map(|f| (f.0, f.1))
            .collect();
        assert_eq!(
            codes,
            vec![
                ("WEAK_EC_KEY", Critical),
                ("RSA_EC_CERTIFICATE_KEY", Critical)
            ]
        );
    }

    /// EPV-ADR-002 key-exchange tiers.
    #[test]
    fn key_exchange_groups_are_tiered() {
        let interim = [
            "secp384r1",
            "secp521r1",
            "ffdhe3072",
            "ffdhe4096",
            "ffdhe6144",
            "ffdhe8192",
        ];
        let critical = [
            "x25519",
            "x448",
            "secp256r1",
            "prime256v1",
            "brainpoolP256r1",
            "brainpoolP384r1",
            "ffdhe2048",
        ];
        for group in interim {
            let mut result = modern_result();
            result.key_exchange_group = Some(group.to_string());
            let assessment = assess(&result);
            assert_eq!(
                summary(&assessment),
                vec![("INTERIM_KEY_EXCHANGE", Warning, KeyExchange, group)],
                "group {group}"
            );
            assert_eq!(assessment.pq.key_exchange, PqStatus::Vulnerable);
            assert_eq!(assessment.risk.level, RiskLevel::Interim, "group {group}");
        }
        for group in critical {
            let mut result = modern_result();
            result.key_exchange_group = Some(group.to_string());
            let assessment = assess(&result);
            assert_eq!(
                summary(&assessment),
                vec![("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, group)],
                "group {group}"
            );
            assert_eq!(assessment.risk.level, RiskLevel::AtRisk, "group {group}");
        }
    }

    #[test]
    fn interim_key_exchange_message_is_exact() {
        let mut result = modern_result();
        result.key_exchange_group = Some("secp384r1".to_string());
        let assessment = assess(&result);
        assert_eq!(
            assessment.findings[0].message,
            "Key exchange relies on an interim-tier elliptic-curve or finite-field group (P-384, P-521 or FFDH 3072+) and is not post-quantum safe; migrate to ML-KEM."
        );
    }

    #[test]
    fn groupless_tls12_key_exchange_stays_critical() {
        let mut result = base_result("ECDHE-RSA-AES256-GCM-SHA384", 256, "TLSv1.2");
        result.version_support = versions(false, false, true, true);
        let assessment = assess(&result);
        let kx: Vec<_> = summary(&assessment)
            .into_iter()
            .filter(|f| f.2 == KeyExchange)
            .collect();
        assert_eq!(
            kx,
            vec![("CLASSICAL_KEY_EXCHANGE", Critical, KeyExchange, "ECDHE")]
        );
    }

    #[test]
    fn cnsa_grade_groups_carry_the_cnsa_note() {
        for (group, grade) in [
            ("SecP384r1MLKEM1024", true),
            ("MLKEM1024", true),
            ("X25519MLKEM768", false),
            ("MLKEM768", false),
        ] {
            let mut result = modern_result();
            result.key_exchange_group = Some(group.to_string());
            let message = assess(&result).findings[0].message.clone();
            let expected = if grade {
                "Key exchange uses a post-quantum ML-KEM group (CNSA 2.0 grade)."
            } else {
                "Key exchange uses a post-quantum ML-KEM group."
            };
            assert_eq!(message, expected, "group {group}");
        }
    }

    /// EPV-REQ-003 AC-5, EPV-ADR-012.
    #[test]
    fn expired_certificate_is_a_critical_certificate_invalid_finding() {
        let mut result = modern_result();
        result.validation = Some(CertValidation {
            hostname_match: passed("matches SAN"),
            expiry_check: failed("expired (ended Jan  1 00:00:00 2020 GMT)"),
            chain_valid: passed("chain verified against system trust store"),
        });
        let assessment = assess(&result);
        assert_eq!(
            summary(&assessment),
            vec![
                ("CERTIFICATE_INVALID", Critical, Certificate, "expiry"),
                ("PQ_KEY_EXCHANGE", Info, KeyExchange, HYBRID_GROUP),
            ]
        );
        assert_eq!(
            assessment.findings[0].message,
            "expired (ended Jan  1 00:00:00 2020 GMT)"
        );
        assert_eq!(
            assessment.risk,
            EndpointRisk {
                level: RiskLevel::AtRisk,
                at_risk: true,
                reasons: vec!["CERTIFICATE_INVALID expiry".to_string()],
            }
        );
    }

    #[test]
    fn each_failed_validation_check_is_its_own_finding_in_check_order() {
        let mut result = modern_result();
        result.validation = Some(CertValidation {
            hostname_match: failed("hostname \"a\" does not match any SAN"),
            expiry_check: failed("not yet valid (starts later)"),
            chain_valid: failed("chain error"),
        });
        let found: Vec<_> = assess(&result)
            .findings
            .into_iter()
            .filter(|f| f.code == "CERTIFICATE_INVALID")
            .map(|f| (f.subject, f.message, f.severity, f.category))
            .collect();
        assert_eq!(
            found,
            vec![
                (
                    "hostname".to_string(),
                    "hostname \"a\" does not match any SAN".to_string(),
                    Critical,
                    Certificate
                ),
                (
                    "expiry".to_string(),
                    "not yet valid (starts later)".to_string(),
                    Critical,
                    Certificate
                ),
                (
                    "chain".to_string(),
                    "chain error".to_string(),
                    Critical,
                    Certificate
                ),
            ]
        );
    }

    #[test]
    fn no_validation_or_unrun_checks_yield_no_certificate_invalid() {
        let mut result = modern_result();
        result.validation = None;
        assert!(
            !assess(&result)
                .findings
                .iter()
                .any(|f| f.code == "CERTIFICATE_INVALID")
        );
        result.validation = Some(CertValidation {
            hostname_match: None,
            expiry_check: None,
            chain_valid: None,
        });
        assert!(
            !assess(&result)
                .findings
                .iter()
                .any(|f| f.code == "CERTIFICATE_INVALID")
        );
    }

    /// EPV-ADR-030: `--no-verify` leaves `chain_valid` unset but the hostname and
    /// expiry checks still count; an absent chain check never fires.
    #[test]
    fn chain_not_checked_still_reports_hostname_and_expiry_failures() {
        let failed = |message: &str| {
            Some(ValidationResult {
                passed: false,
                message: message.to_string(),
            })
        };
        let mut result = modern_result();
        result.validation = Some(CertValidation {
            hostname_match: failed("hostname \"a\" does not match certificate"),
            expiry_check: failed("expired"),
            chain_valid: None,
        });
        let assessment = assess(&result);
        let invalid: Vec<(&str, &str)> = assessment
            .findings
            .iter()
            .filter(|f| f.code == "CERTIFICATE_INVALID")
            .map(|f| (f.subject.as_str(), f.message.as_str()))
            .collect();
        assert_eq!(
            invalid,
            vec![
                ("hostname", "hostname \"a\" does not match certificate"),
                ("expiry", "expired"),
            ]
        );
        assert_eq!(assessment.risk.level, RiskLevel::AtRisk);
    }

    #[test]
    fn verdict_reasons_list_only_the_deciding_severity_in_finding_order() {
        // Critical (decides) + Warning + Info.
        let mut result = base_result("ECDHE-RSA-AES128-SHA", 128, "TLSv1.2");
        result.key_exchange_group = Some("x25519".to_string());
        result.version_support = versions(true, false, true, false);
        result.cert_chain = vec![cert("leaf", "CA", "sha256WithRSAEncryption", "RSA", 2048)];
        let risk = assess(&result).risk;
        assert_eq!(risk.level, RiskLevel::AtRisk);
        assert!(risk.at_risk);
        assert_eq!(
            risk.reasons,
            vec![
                "LEGACY_PROTOCOL TLS 1.0".to_string(),
                "CLASSICAL_KEY_EXCHANGE x25519".to_string(),
            ]
        );

        // Warning only: NO_TLS13, CBC and the interim leaf; no Critical.
        let mut result = base_result("ECDHE-RSA-AES128-SHA", 128, "TLSv1.2");
        result.key_exchange_group = Some(HYBRID_GROUP.to_string());
        result.version_support = versions(false, false, true, false);
        result.cert_chain = vec![cert("leaf", "CA", "sha256WithRSAEncryption", "RSA", 2048)];
        let risk = assess(&result).risk;
        assert_eq!(risk.level, RiskLevel::Interim);
        assert!(!risk.at_risk);
        assert_eq!(
            risk.reasons,
            vec![
                "NO_TLS13 TLS 1.3".to_string(),
                "CBC_MODE_CIPHER ECDHE-RSA-AES128-SHA (TLS 1.2)".to_string(),
                "INTERIM_CERTIFICATE_KEY leaf leaf".to_string(),
            ]
        );
    }

    #[test]
    fn info_findings_alone_are_not_at_risk() {
        let risk = assess(&modern_result()).risk;
        assert_eq!(risk, EndpointRisk::default());
        assert_eq!(risk.level, RiskLevel::NotAtRisk);
    }

    #[test]
    fn unknown_key_exchange_warning_makes_the_endpoint_interim() {
        let mut result = modern_result();
        result.key_exchange_group = None;
        let risk = assess(&result).risk;
        assert_eq!(risk.level, RiskLevel::Interim);
        assert_eq!(
            risk.reasons,
            vec!["KEY_EXCHANGE_UNKNOWN key exchange".to_string()]
        );
    }

    #[test]
    fn assess_recomputes_risk_ignoring_a_stale_one() {
        let clean = modern_result();
        let mut stale = modern_result();
        stale.assessment.risk = EndpointRisk {
            level: RiskLevel::AtRisk,
            at_risk: true,
            reasons: vec!["STALE x".to_string()],
        };
        assert_eq!(assess(&clean).risk, assess(&stale).risk);
    }
}
