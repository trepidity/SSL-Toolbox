use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertDetails {
    pub common_name: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub issuer: String,
    pub signature_algorithm: String,
    pub public_key_bits: u32,
    /// Subject public key algorithm: `RSA`, `RSA-PSS`, `EC`, `Ed25519`, `Ed448`,
    /// `DSA`, `ML-DSA-<n>`, `SLH-DSA-<params>`, OpenSSL's short name for any other
    /// OID, or `Unknown`. Empty when read from data that predates the field.
    #[serde(default)]
    pub public_key_algorithm: String,
    /// Curve of an EC key: `P-256`, `P-384`, `P-521` for the NIST curves, else
    /// OpenSSL's short name (for example `brainpoolP384r1`). `None` for every
    /// other key type and for data that predates the field (EPV-SPEC-002).
    #[serde(default)]
    pub public_key_curve: Option<String>,
    pub serial_number: String,
    pub sha1_fingerprint: String,
    pub sha256_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateKeySummary {
    pub present: bool,
    pub algorithm: String,
    pub key_size_bits: u32,
    pub security_bits: u32,
    pub matches_leaf_certificate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PfxDetails {
    pub cert_chain: Vec<CertDetails>,
    pub private_key: PrivateKeySummary,
}

/// A `GeneralName` choice from RFC 5280 §4.2.1.6, restricted to the seven that
/// OpenSSL's `subjectAltName` config syntax can express.
///
/// `x400Address` [3] and `ediPartyName` [5] are deliberately absent: RFC 5280
/// defines them, but `openssl.cnf` has no syntax for either, so a config file
/// cannot carry them at all. Offering them would produce a config OpenSSL
/// rejects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SanKind {
    /// `dNSName` [2]
    Dns,
    /// `iPAddress` [7]
    Ip,
    /// `rfc822Name` [1]
    Email,
    /// `uniformResourceIdentifier` [6]
    Uri,
    /// `registeredID` [8]
    RegisteredId,
    /// `otherName` [0] — value is `OID;type:value`
    OtherName,
    /// `directoryName` [4] — in a config the value names a section holding a DN
    DirName,
}

impl SanKind {
    /// Every kind, in the order a user is most likely to want them.
    pub const ALL: [SanKind; 7] = [
        SanKind::Dns,
        SanKind::Ip,
        SanKind::Email,
        SanKind::Uri,
        SanKind::RegisteredId,
        SanKind::OtherName,
        SanKind::DirName,
    ];

    /// The key OpenSSL's `subjectAltName` section uses for this kind.
    pub fn config_key(self) -> &'static str {
        match self {
            SanKind::Dns => "DNS",
            SanKind::Ip => "IP",
            SanKind::Email => "email",
            SanKind::Uri => "URI",
            SanKind::RegisteredId => "RID",
            SanKind::OtherName => "otherName",
            SanKind::DirName => "dirName",
        }
    }

    /// Human label, used by both front-ends.
    pub fn label(self) -> &'static str {
        match self {
            SanKind::Dns => "DNS",
            SanKind::Ip => "IP address",
            SanKind::Email => "Email",
            SanKind::Uri => "URI",
            SanKind::RegisteredId => "Registered ID",
            SanKind::OtherName => "Other name",
            SanKind::DirName => "Directory name",
        }
    }

    /// Parse an `[alt_names]` key. Case-insensitive: OpenSSL's own docs mix
    /// `email`/`Email` and real configs mix more than that.
    pub fn from_config_key(key: &str) -> Option<Self> {
        match key.to_ascii_lowercase().as_str() {
            "dns" => Some(SanKind::Dns),
            "ip" => Some(SanKind::Ip),
            "email" => Some(SanKind::Email),
            "uri" => Some(SanKind::Uri),
            "rid" => Some(SanKind::RegisteredId),
            "othername" => Some(SanKind::OtherName),
            "dirname" => Some(SanKind::DirName),
            _ => None,
        }
    }
}

/// One subject alternative name: a type and its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanName {
    pub kind: SanKind,
    pub value: String,
}

impl SanName {
    pub fn new(kind: SanKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }
}

/// What the toolbox is able to read out of an existing OpenSSL config.
///
/// This is deliberately *not* `ConfigInputs`. `ConfigInputs` is a complete
/// description of a config this tool generates; a summary is a partial reading of
/// a config someone else wrote, where every field may be absent and anything the
/// toolbox does not model is reported rather than dropped. Nothing is ever
/// rewritten from a summary — see CSR-ADR-003 and CSR-SPEC-010.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigSummary {
    pub common_name: Option<String>,
    pub country: Option<String>,
    pub state: Option<String>,
    pub locality: Option<String>,
    pub organization: Option<String>,
    pub org_unit: Option<String>,
    pub email: Option<String>,
    pub key_size: Option<u32>,
    pub extended_key_usage: Option<String>,
    /// Every SAN the config declares, in file order, each with its RFC 5280 type.
    pub sans: Vec<SanName>,
    /// Every section header found, in file order — including ones the toolbox
    /// does not interpret, so the reader can see what is being preserved.
    pub sections: Vec<String>,
    /// Things worth a human's attention. Never fatal: a config the toolbox
    /// cannot fully read is still a config it must let you edit and save.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigInputs {
    pub common_name: String,
    pub country: String,
    pub state: String,
    pub locality: String,
    pub organization: String,
    pub org_unit: String,
    pub email: String,
    /// Additional SANs. The common name is always emitted as `DNS.1` on top.
    pub sans: Vec<SanName>,
    pub key_size: u32,
    pub extended_key_usage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertValidation {
    pub hostname_match: Option<ValidationResult>,
    pub expiry_check: Option<ValidationResult>,
    pub chain_valid: Option<ValidationResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub passed: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherInfo {
    pub name: String,
    pub bits: i32,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsVersionProbeResult {
    pub label: String,
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCipherScanResult {
    pub protocol: String,
    pub tested_cipher_count: usize,
    pub supported_ciphers: Vec<CipherInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCheckResult {
    pub host: String,
    pub port: u16,
    pub cipher: CipherInfo,
    pub cert_chain: Vec<CertDetails>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_chain_pem: Vec<String>,
    pub version_support: Vec<TlsVersionProbeResult>,
    pub cipher_scan: Vec<TlsCipherScanResult>,
    pub validation: Option<CertValidation>,
    /// True when the server's Certificate message order differed from the
    /// reconstructed leaf-first path in `cert_chain` (a server misconfiguration
    /// that can break strict, non-path-building TLS clients).
    #[serde(default)]
    pub chain_sent_out_of_order: bool,
    /// `SSL_get0_group_name` of the default handshake; `None` when OpenSSL
    /// reports no group (for example static RSA key exchange).
    #[serde(default)]
    pub key_exchange_group: Option<String>,
    /// Per-group ML-KEM probes. Populated by HTTPS/LDAPS when the server
    /// supports TLS 1.3 (EPV-ADR-010); empty otherwise.
    #[serde(default)]
    pub pq_group_probes: Vec<KeyExchangeGroupProbe>,
    /// Size in bits of the server's ephemeral key for a TLS 1.2 or older
    /// connection (`SSL_get_peer_tmp_key`); `None` for TLS 1.3, static RSA key
    /// exchange and results recorded before the field existed (EPV-ADR-025).
    #[serde(default)]
    pub peer_temp_key_bits: Option<u32>,
    /// Weak-crypto, RSA/EC exposure and PQ-readiness assessment, computed in core.
    #[serde(default)]
    pub assessment: CryptoAssessment,
}

/// How serious a finding is. Ordered: `Critical` > `Warning` > `Info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FindingSeverity {
    Info,
    Warning,
    Critical,
}

/// What a finding is about. Declaration order is the finding sort order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FindingCategory {
    Protocol,
    Cipher,
    KeyExchange,
    Certificate,
}

/// Quantum-resistance of key exchange or authentication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PqStatus {
    Vulnerable,
    Hybrid,
    PostQuantum,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub code: String,
    pub severity: FindingSeverity,
    pub category: FindingCategory,
    /// The protocol, suite, group or certificate the finding is about.
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqReadiness {
    pub key_exchange: PqStatus,
    pub key_exchange_detail: String,
    pub authentication: PqStatus,
    pub authentication_detail: String,
    pub pq_safe: bool,
    /// What the Negotiated Connection line shows for the key exchange
    /// (EPV-ADR-031): the group, `DHE <bits>`, `RSA` or `Unknown`. Empty on
    /// results recorded before the field existed.
    #[serde(default)]
    pub negotiated_key_exchange: String,
}

/// How exposed an endpoint is. Ordered: `AtRisk` > `Interim` > `NotAtRisk`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum RiskLevel {
    #[default]
    NotAtRisk,
    Interim,
    AtRisk,
}

/// The risk verdict (EPV-SPEC-002): `AtRisk` if any finding is Critical, else
/// `Interim` if any is Warning, else `NotAtRisk`. The default exists only to
/// deserialize data that predates the field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRisk {
    pub level: RiskLevel,
    /// True only for `RiskLevel::AtRisk`.
    pub at_risk: bool,
    /// `"<CODE> <subject>"` for each finding of the deciding severity, in
    /// finding order; empty for `NotAtRisk`.
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAssessment {
    /// Sorted by severity (descending), then category, then insertion order.
    pub findings: Vec<SecurityFinding>,
    pub pq: PqReadiness,
    /// Always computed by `assess`.
    #[serde(default)]
    pub risk: EndpointRisk,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyExchangeGroupProbe {
    pub group: String,
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapAttribute {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapConfigCheckResult {
    pub host: String,
    pub port: u16,
    pub authentication: String,
    pub attributes: Vec<LdapAttribute>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertFormat {
    Pem,
    Der,
    Pkcs12,
    Pkcs7,
    Base64,
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CsrDefaults {
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub locality: String,
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub org_unit: String,
    #[serde(default)]
    pub email: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_critical_above_warning_above_info() {
        assert!(FindingSeverity::Critical > FindingSeverity::Warning);
        assert!(FindingSeverity::Warning > FindingSeverity::Info);
    }

    #[test]
    fn category_sorts_in_declaration_order() {
        let mut categories = vec![
            FindingCategory::Certificate,
            FindingCategory::Protocol,
            FindingCategory::KeyExchange,
            FindingCategory::Cipher,
        ];
        categories.sort();
        assert_eq!(
            categories,
            vec![
                FindingCategory::Protocol,
                FindingCategory::Cipher,
                FindingCategory::KeyExchange,
                FindingCategory::Certificate,
            ]
        );
    }

    #[test]
    fn enums_serialize_as_variant_names() {
        assert_eq!(
            serde_json::to_string(&FindingSeverity::Critical).unwrap(),
            "\"Critical\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::KeyExchange).unwrap(),
            "\"KeyExchange\""
        );
        assert_eq!(
            serde_json::to_string(&PqStatus::PostQuantum).unwrap(),
            "\"PostQuantum\""
        );
    }

    #[test]
    fn pq_readiness_defaults_to_unknown_and_not_safe() {
        assert_eq!(
            PqReadiness::default(),
            PqReadiness {
                key_exchange: PqStatus::Unknown,
                key_exchange_detail: String::new(),
                authentication: PqStatus::Unknown,
                authentication_detail: String::new(),
                pq_safe: false,
                negotiated_key_exchange: String::new(),
            }
        );
        assert_eq!(
            CryptoAssessment::default(),
            CryptoAssessment {
                findings: Vec::new(),
                pq: PqReadiness::default(),
                risk: EndpointRisk {
                    level: RiskLevel::NotAtRisk,
                    at_risk: false,
                    reasons: Vec::new(),
                },
            }
        );
    }

    #[test]
    fn old_tls_check_result_json_deserializes_with_defaults() {
        let json = r#"{
            "host": "example.com", "port": 443,
            "cipher": {"name": "TLS_AES_256_GCM_SHA384", "bits": 256, "protocol": "TLSv1.3"},
            "cert_chain": [{
                "common_name": "example.com", "sans": [], "not_before": "", "not_after": "",
                "issuer": "CA", "signature_algorithm": "sha256WithRSAEncryption",
                "public_key_bits": 2048, "serial_number": "01",
                "sha1_fingerprint": "", "sha256_fingerprint": ""
            }],
            "version_support": [], "cipher_scan": [], "validation": null
        }"#;
        let result: TlsCheckResult = serde_json::from_str(json).unwrap();
        assert_eq!(result.key_exchange_group, None);
        assert_eq!(result.peer_temp_key_bits, None);
        assert!(result.pq_group_probes.is_empty());
        assert_eq!(result.assessment, CryptoAssessment::default());
        assert_eq!(result.cert_chain[0].public_key_algorithm, "");
        assert_eq!(result.cert_chain[0].public_key_curve, None);
        assert_eq!(result.assessment.risk, EndpointRisk::default());
    }

    #[test]
    fn risk_level_orders_at_risk_above_interim_above_not_at_risk() {
        assert!(RiskLevel::AtRisk > RiskLevel::Interim);
        assert!(RiskLevel::Interim > RiskLevel::NotAtRisk);
    }

    #[test]
    fn risk_level_serializes_as_variant_name_and_defaults_to_not_at_risk() {
        assert_eq!(
            serde_json::to_string(&RiskLevel::NotAtRisk).unwrap(),
            "\"NotAtRisk\""
        );
        assert_eq!(
            serde_json::to_string(&RiskLevel::Interim).unwrap(),
            "\"Interim\""
        );
        assert_eq!(
            serde_json::to_string(&RiskLevel::AtRisk).unwrap(),
            "\"AtRisk\""
        );
        assert_eq!(
            EndpointRisk::default(),
            EndpointRisk {
                level: RiskLevel::NotAtRisk,
                at_risk: false,
                reasons: Vec::new(),
            }
        );
    }

    #[test]
    fn assessment_round_trips_through_json_with_snake_case_fields() {
        let assessment = CryptoAssessment {
            findings: vec![SecurityFinding {
                code: "NO_TLS13".to_string(),
                severity: FindingSeverity::Warning,
                category: FindingCategory::Protocol,
                subject: "TLS 1.3".to_string(),
                message: "m".to_string(),
            }],
            pq: PqReadiness {
                key_exchange: PqStatus::Hybrid,
                key_exchange_detail: "d".to_string(),
                authentication: PqStatus::Vulnerable,
                authentication_detail: "a".to_string(),
                pq_safe: false,
                negotiated_key_exchange: String::new(),
            },
            risk: EndpointRisk {
                level: RiskLevel::Interim,
                at_risk: false,
                reasons: vec!["NO_TLS13 TLS 1.3".to_string()],
            },
        };
        let json = serde_json::to_value(&assessment).unwrap();
        assert_eq!(json["pq"]["key_exchange_detail"], "d");
        assert_eq!(json["pq"]["pq_safe"], false);
        assert_eq!(json["findings"][0]["severity"], "Warning");
        let back: CryptoAssessment = serde_json::from_value(json).unwrap();
        assert_eq!(back, assessment);
    }
}
