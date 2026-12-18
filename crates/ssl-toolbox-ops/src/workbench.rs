use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ssl_toolbox_core::config::summarize_workspace_conf;
use ssl_toolbox_core::key_csr::csr_details_and_spki;
use ssl_toolbox_core::x509_utils::leaf_details_and_spki;
use ssl_toolbox_core::{ConfigSummary, SanKind, SanName};

use crate::audit::{ValidationAuditEntry, ValidationAuditStatus};
use crate::endpoint::EndpointProtocol;
use crate::workflow::ActionKind;
use crate::workflow::{ArtifactKind, CaRequestRecord, WorkspaceSnapshot, detect_artifact_kind};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeysetArtifacts {
    pub config: Option<String>,
    pub key: Option<String>,
    pub csr: Option<String>,
    pub cert: Option<String>,
    pub chain: Option<String>,
    pub pfx: Option<String>,
    pub legacy_pfx: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeysetStatus {
    Complete,
    CaPending,
    SpkiMismatch,
    Incomplete,
    ConfigOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeysetRecord {
    pub id: String,
    pub stem: String,
    pub directory: String,
    pub common_name: String,
    pub has_common_name: bool,
    pub sans: Vec<String>,
    pub issuer: Option<String>,
    pub serial_number: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub spki_sha256: Option<String>,
    pub csr_cert_spki_match: Option<bool>,
    pub status: KeysetStatus,
    pub artifacts: KeysetArtifacts,
    pub ca_request: Option<CaRequestRecord>,
    pub linked_endpoint: Option<LinkedEndpoint>,
    pub metadata_errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedEndpoint {
    pub host: String,
    pub port: u16,
    pub protocol: EndpointProtocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigRecord {
    pub path: String,
    pub name: String,
    pub directory: String,
    pub summary: ConfigSummary,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkbenchInventory {
    pub root: String,
    pub total_files: usize,
    pub truncated: bool,
    pub keysets: Vec<KeysetRecord>,
    pub configs: Vec<ConfigRecord>,
}

impl WorkbenchInventory {
    /// Scan `root` and assemble grouped keysets and parsed OpenSSL configs.
    ///
    /// Never reads `.key` or `.pfx` bytes so encrypted secrets are never touched
    /// or prompted for during workspace indexing.
    pub fn scan(
        root: &Path,
        ca_requests: &[CaRequestRecord],
        audits: &[ValidationAuditEntry],
    ) -> Self {
        Self::scan_with_imports(root, &[], ca_requests, audits)
    }

    /// Scan `root` and merge individually imported files from outside `root`.
    pub fn scan_with_imports(
        root: &Path,
        imported_files: &[String],
        ca_requests: &[CaRequestRecord],
        audits: &[ValidationAuditEntry],
    ) -> Self {
        let snapshot = WorkspaceSnapshot::scan(root);
        Self::from_snapshot_with_imports(&snapshot, imported_files, ca_requests, audits)
    }

    pub fn from_snapshot(
        snapshot: &WorkspaceSnapshot,
        ca_requests: &[CaRequestRecord],
        audits: &[ValidationAuditEntry],
    ) -> Self {
        Self::from_snapshot_with_imports(snapshot, &[], ca_requests, audits)
    }

    pub fn from_snapshot_with_imports(
        snapshot: &WorkspaceSnapshot,
        imported_files: &[String],
        ca_requests: &[CaRequestRecord],
        audits: &[ValidationAuditEntry],
    ) -> Self {
        Self::index(
            snapshot,
            imported_files,
            ca_requests,
            &BTreeMap::new(),
            audits,
        )
    }

    pub fn scan_workspace(
        root: &Path,
        state: &crate::settings::UiState,
        audits: &[ValidationAuditEntry],
    ) -> Self {
        Self::index(
            &WorkspaceSnapshot::scan(root),
            &state.imported_files,
            &state.ca_requests,
            &state.ca_request_spki,
            audits,
        )
    }

    fn index(
        snapshot: &WorkspaceSnapshot,
        imported_files: &[String],
        ca_requests: &[CaRequestRecord],
        order_keys: &BTreeMap<String, String>,
        audits: &[ValidationAuditEntry],
    ) -> Self {
        let root = &snapshot.root;
        let mut groups: BTreeMap<(String, String), KeysetArtifacts> = BTreeMap::new();
        let mut configs = Vec::new();
        let mut seen_paths = std::collections::BTreeSet::new();

        let mut add_artifact = |full_path: PathBuf, rel_dir: String, kind: ArtifactKind| {
            let full_str = full_path.display().to_string();
            if !seen_paths.insert(full_str.clone()) {
                return;
            }
            let stem = keyset_stem(&full_path, kind);
            let entry = groups.entry((rel_dir, stem)).or_default();

            match kind {
                ArtifactKind::Config => {
                    entry.config.get_or_insert_with(|| full_str.clone());
                    if let Ok(text) = fs::read_to_string(&full_path) {
                        let name = full_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| full_str.clone());
                        let directory = full_path
                            .parent()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| root.display().to_string());
                        configs.push(ConfigRecord {
                            path: full_str,
                            name,
                            directory,
                            summary: summarize_workspace_conf(&text),
                        });
                    }
                }
                ArtifactKind::Key => {
                    entry.key.get_or_insert(full_str);
                }
                ArtifactKind::Csr => {
                    entry.csr.get_or_insert(full_str);
                }
                ArtifactKind::Cert => {
                    entry.cert.get_or_insert(full_str);
                }
                ArtifactKind::Chain => {
                    entry.chain.get_or_insert(full_str);
                }
                ArtifactKind::Pfx => {
                    entry.pfx.get_or_insert(full_str);
                }
                ArtifactKind::LegacyPfx => {
                    entry.legacy_pfx.get_or_insert(full_str);
                }
            }
        };

        for file in &snapshot.files {
            let full_path = root.join(&file.path);
            let rel_dir = file
                .path
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            add_artifact(full_path, rel_dir, file.kind);
        }

        for raw_path in imported_files {
            let path = PathBuf::from(raw_path.trim());
            if !path.is_file() {
                continue;
            }
            if let Some(kind) = detect_artifact_kind(&path) {
                let dir_key = path
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                add_artifact(path, dir_key, kind);
            }
        }

        let config_by_path: BTreeMap<&str, &ConfigSummary> = configs
            .iter()
            .map(|c| (c.path.as_str(), &c.summary))
            .collect();

        let endpoints = linked_endpoints(audits);
        let mut orders = BTreeMap::new();
        for order in ca_requests {
            if !order.csr_path.is_empty()
                && let Ok(path) = fs::canonicalize(&order.csr_path)
            {
                orders.entry(path).or_insert(order);
            }
        }
        let mut keysets = Vec::with_capacity(groups.len());
        for ((rel_dir, stem), artifacts) in groups {
            let directory = if rel_dir.is_empty() {
                root.display().to_string()
            } else if Path::new(&rel_dir).is_absolute() {
                rel_dir.clone()
            } else {
                root.join(&rel_dir).display().to_string()
            };
            let id = if rel_dir.is_empty() {
                stem.clone()
            } else {
                format!("{rel_dir}/{stem}")
            };

            let cert_info = artifacts.cert.as_deref().and_then(read_cert_metadata);
            let csr_info = artifacts.csr.as_deref().and_then(read_csr_metadata);
            let conf_summary = artifacts
                .config
                .as_deref()
                .and_then(|p| config_by_path.get(p).copied());

            let mut metadata_errors = Vec::new();
            if artifacts.cert.is_some() && cert_info.is_none() {
                metadata_errors.push("Certificate could not be read or parsed".to_owned());
            }
            if artifacts.csr.is_some() && csr_info.is_none() {
                metadata_errors.push("CSR could not be read or parsed".to_owned());
            }
            let (identity, sans) = if artifacts.cert.is_some() {
                (
                    cert_info.as_ref().map(|cert| &cert.common_name),
                    cert_info.as_ref().map(|cert| cert.sans.clone()),
                )
            } else if artifacts.csr.is_some() {
                (
                    csr_info.as_ref().map(|csr| &csr.common_name),
                    csr_info.as_ref().map(|csr| csr.sans.clone()),
                )
            } else {
                (
                    conf_summary.and_then(|config| config.common_name.as_ref()),
                    conf_summary.map(|config| format_config_sans(&config.sans)),
                )
            };
            let identity = identity.filter(|name| !name.is_empty() && *name != "N/A");
            let linked_endpoint = identity
                .and_then(|name| endpoints.get(&name.to_ascii_lowercase()))
                .cloned();
            let common_name = identity.cloned().unwrap_or_else(|| stem.clone());
            let sans = sans.unwrap_or_default();

            let cert_spki = cert_info.as_ref().and_then(|c| c.spki_sha256.clone());
            let csr_spki = csr_info.as_ref().and_then(|c| c.spki_sha256.clone());
            let csr_cert_spki_match = match (&csr_spki, &cert_spki) {
                (Some(a), Some(b)) => Some(a == b),
                _ => None,
            };
            let ca_request = artifacts.csr.as_ref().and_then(|path| {
                let request = csr_info.as_ref()?;
                let order = *orders.get(&fs::canonicalize(path).ok()?)?;
                if let Some(key) = order_keys.get(&order.request_id) {
                    if Some(key) != csr_spki.as_ref() {
                        return None;
                    }
                } else if !order.common_name.is_empty()
                    && !order.common_name.eq_ignore_ascii_case(&request.common_name)
                {
                    return None;
                }
                Some(order.clone())
            });
            let spki_sha256 = if artifacts.cert.is_some() {
                cert_spki
            } else {
                csr_spki
            };
            let status = if metadata_errors.is_empty() {
                classify_keyset_status(&artifacts, csr_cert_spki_match, ca_request.is_some())
            } else {
                KeysetStatus::Incomplete
            };

            keysets.push(KeysetRecord {
                id,
                stem,
                directory,
                common_name,
                has_common_name: identity.is_some(),
                sans,
                issuer: cert_info.as_ref().map(|c| c.issuer.clone()),
                serial_number: cert_info.as_ref().map(|c| c.serial_number.clone()),
                not_before: cert_info.as_ref().map(|c| c.not_before.clone()),
                not_after: cert_info.as_ref().map(|c| c.not_after.clone()),
                spki_sha256,
                csr_cert_spki_match,
                status,
                artifacts,
                ca_request,
                linked_endpoint,
                metadata_errors,
            });
        }

        configs.sort_by(|a, b| a.path.cmp(&b.path));
        keysets.sort_by(|a, b| {
            a.common_name
                .cmp(&b.common_name)
                .then_with(|| a.id.cmp(&b.id))
        });

        Self {
            root: root.display().to_string(),
            total_files: snapshot.files.len(),
            truncated: snapshot.files.len() >= 200,
            keysets,
            configs,
        }
    }
}

struct CertMeta {
    common_name: String,
    sans: Vec<String>,
    issuer: String,
    serial_number: String,
    not_before: String,
    not_after: String,
    spki_sha256: Option<String>,
}

struct CsrMeta {
    common_name: String,
    sans: Vec<String>,
    spki_sha256: Option<String>,
}

fn read_cert_metadata(path: &str) -> Option<CertMeta> {
    let bytes = fs::read(path).ok()?;
    let (leaf, key) = leaf_details_and_spki(&bytes).ok()?;
    Some(CertMeta {
        common_name: leaf.common_name,
        sans: leaf.sans,
        issuer: leaf.issuer,
        serial_number: leaf.serial_number,
        not_before: leaf.not_before,
        not_after: leaf.not_after,
        spki_sha256: Some(key),
    })
}

fn read_csr_metadata(path: &str) -> Option<CsrMeta> {
    let bytes = fs::read(path).ok()?;
    let (common_name, sans, key) = csr_details_and_spki(&bytes).ok()?;
    Some(CsrMeta {
        common_name,
        sans,
        spki_sha256: Some(key),
    })
}

fn format_config_sans(sans: &[SanName]) -> Vec<String> {
    sans.iter()
        .map(|san| {
            let prefix = match san.kind {
                SanKind::Dns => "DNS",
                SanKind::Ip => "IP",
                SanKind::Email => "Email",
                SanKind::Uri => "URI",
                SanKind::RegisteredId => "RID",
                SanKind::OtherName => "otherName",
                SanKind::DirName => "dirName",
            };
            format!("{prefix}: {}", san.value)
        })
        .collect()
}

fn linked_endpoints(audits: &[ValidationAuditEntry]) -> BTreeMap<String, LinkedEndpoint> {
    let mut endpoints = BTreeMap::new();
    for entry in audits.iter().rev() {
        if entry.status != ValidationAuditStatus::Success {
            continue;
        }
        let protocol = match entry.kind {
            ActionKind::VerifyHttps => EndpointProtocol::Https,
            ActionKind::VerifyLdaps => EndpointProtocol::Ldaps,
            ActionKind::VerifySmtp => EndpointProtocol::Smtp,
            ActionKind::VerifySqlServer => EndpointProtocol::SqlServer,
            _ => continue,
        };
        let leaf_name = entry
            .result
            .as_ref()
            .and_then(|result| result.leaf_common_name.as_deref());
        for name in std::iter::once(entry.host.as_str()).chain(leaf_name) {
            endpoints
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| LinkedEndpoint {
                    host: entry.host.clone(),
                    port: entry.port,
                    protocol,
                });
        }
    }
    endpoints
}

fn classify_keyset_status(
    artifacts: &KeysetArtifacts,
    csr_cert_spki_match: Option<bool>,
    has_ca_request: bool,
) -> KeysetStatus {
    if csr_cert_spki_match == Some(false) {
        return KeysetStatus::SpkiMismatch;
    }
    if artifacts.csr.is_some() && artifacts.cert.is_none() && has_ca_request {
        return KeysetStatus::CaPending;
    }
    if artifacts.key.is_some()
        && artifacts.cert.is_some()
        && (artifacts.pfx.is_some() || artifacts.legacy_pfx.is_some())
    {
        return KeysetStatus::Complete;
    }
    if artifacts.config.is_some()
        && artifacts.key.is_none()
        && artifacts.csr.is_none()
        && artifacts.cert.is_none()
        && artifacts.pfx.is_none()
        && artifacts.legacy_pfx.is_none()
    {
        return KeysetStatus::ConfigOnly;
    }
    KeysetStatus::Incomplete
}

fn keyset_stem(path: &Path, kind: ArtifactKind) -> String {
    let raw = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = raw.to_ascii_lowercase();
    match kind {
        ArtifactKind::LegacyPfx => {
            strip_suffix_ci(&raw, &lower, &["-legacy", "_legacy", ".legacy"])
        }
        ArtifactKind::Chain => strip_suffix_ci(&raw, &lower, &["-chain", "_chain", ".chain"]),
        ArtifactKind::Key => strip_suffix_ci(&raw, &lower, &[".key", "-key", "_key"]),
        ArtifactKind::Csr => strip_suffix_ci(&raw, &lower, &[".csr", "-csr", "_csr"]),
        _ => raw,
    }
}

fn strip_suffix_ci(raw: &str, lower: &str, suffixes: &[&str]) -> String {
    for suffix in suffixes {
        if lower.ends_with(suffix) && raw.len() > suffix.len() {
            return raw[..raw.len() - suffix.len()].to_string();
        }
    }
    raw.to_string()
}

/// Normalize a user-supplied directory path into a canonical-ish `PathBuf` without
/// failing when the directory does not exist yet.
pub fn resolve_workspace_root(root: Option<&str>) -> Option<PathBuf> {
    root.map(str::trim)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssl_toolbox_core::key_csr::generate_key_and_csr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ssl-toolbox-workbench-{label}-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_sample_conf(path: &Path, cn: &str) {
        fs::write(
            path,
            format!(
                "[req_distinguished_name]\nC = US\nO = Acme\nCN = {cn}\n\n[alt_names]\nDNS.1 = {cn}\nDNS.2 = alt.{cn}\n"
            ),
        )
        .expect("write conf");
    }

    // Group composite extensions correctly to avoid splitting one keyset (Jared GO, review #17).
    #[test]
    fn keyset_stem_groups_composite_extensions_with_base_name() {
        assert_eq!(
            keyset_stem(Path::new("api/service.key.pem"), ArtifactKind::Key),
            "service"
        );
        assert_eq!(
            keyset_stem(Path::new("api/service.csr.pem"), ArtifactKind::Csr),
            "service"
        );
        assert_eq!(
            keyset_stem(Path::new("api/service-chain.pem"), ArtifactKind::Chain),
            "service"
        );
        assert_eq!(
            keyset_stem(Path::new("api/service.legacy.pfx"), ArtifactKind::LegacyPfx),
            "service"
        );
    }

    // Keep directory identities separate so CA orders cannot cross environments (Jared GO, review #17).
    #[test]
    fn workbench_groups_files_per_directory_and_parses_configs_and_csrs() {
        let root = unique_dir("grouping");
        let prod = root.join("prod");
        let staging = root.join("staging");
        fs::create_dir_all(&prod).unwrap();
        fs::create_dir_all(&staging).unwrap();

        let prod_cnf = prod.join("api.cnf");
        let prod_key = prod.join("api.key");
        let prod_csr = prod.join("api.csr");
        write_sample_conf(&prod_cnf, "api.prod.internal");
        generate_key_and_csr(
            prod_cnf.to_str().unwrap(),
            prod_key.to_str().unwrap(),
            prod_csr.to_str().unwrap(),
            "changeit",
        )
        .expect("generate prod key and csr");

        let staging_cnf = staging.join("api.cnf");
        write_sample_conf(&staging_cnf, "api.staging.internal");

        let ca_requests = vec![CaRequestRecord {
            request_id: "REQ-9001".to_string(),
            common_name: "api.prod.internal".to_string(),
            description: "Prod API".to_string(),
            profile: "SSL".to_string(),
            csr_path: prod_csr.display().to_string(),
            timestamp_secs: 1_700_000_000,
        }];

        let inventory = WorkbenchInventory::scan(&root, &ca_requests, &[]);
        assert_eq!(inventory.configs.len(), 2);
        assert_eq!(inventory.keysets.len(), 2);

        let prod_ks = inventory
            .keysets
            .iter()
            .find(|k| k.common_name == "api.prod.internal")
            .expect("prod keyset");
        assert_eq!(prod_ks.status, KeysetStatus::CaPending);
        assert!(prod_ks.artifacts.config.is_some());
        assert!(prod_ks.artifacts.key.is_some());
        assert!(prod_ks.artifacts.csr.is_some());
        assert!(prod_ks.spki_sha256.is_some());
        assert_eq!(
            prod_ks.ca_request.as_ref().map(|r| r.request_id.as_str()),
            Some("REQ-9001")
        );

        let staging_ks = inventory
            .keysets
            .iter()
            .find(|k| k.common_name == "api.staging.internal")
            .expect("staging keyset");
        assert_eq!(staging_ks.status, KeysetStatus::ConfigOnly);

        let _ = fs::remove_dir_all(&root);
    }

    // Flag unlike public keys to avoid presenting a mismatched certificate as ready (Jared GO, review #17).
    #[test]
    fn workbench_flags_spki_mismatch_between_csr_and_cert() {
        const OTHER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIC9jCCAd6gAwIBAgIUAM/pq03LBhpFIsmtSCpuVVirAqkwDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQc3ZjLmV4YW1wbGUudGVzdDAeFw0yNjEyMTgxNjI1NDZa
Fw0zNjEyMTUxNjI1NDZaMBsxGTAXBgNVBAMMEHN2Yy5leGFtcGxlLnRlc3QwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDXObDgWJrEWM0BgqzQiI/tPJUN
QAw2y2kO+fAlsb69LBb8voocBmrr5PePztSEZ1sNi8dTNcfOHL+M5iVsE2KfV2dY
QOgLe/8N0PDlgqyyTCZAOdtQgGDsi75mVXrPyCmH+EJ7XT5QevQ+4nKBmnE5tgjO
zxreWffxN/hN40IhfWZML/M7PvFXGNUH4jenZcvU0qnkWDeSNK6MdDUEj40x91v5
QGiQlDKLUvkeQ2ntfDJNv+U+xHL/P9CHxS4pLozYDDjhMbEMAicLicK7IUjJhV2z
AmNU0fiO0tDx+oBicc1RDABJsk1iT0FovgZV9XOo5SYEjb51dFJr3/+nF8x9AgMB
AAGjMjAwMB0GA1UdDgQWBBSv/SHm2tEfzBvekjPzGPrhzUQosjAPBgNVHRMBAf8E
BTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAgBDXVg/Q9/4h2JhbFKQ51Y3/HYlc/
cP0OGvVWuBAhkl73gLNB/nf3LCIMuocpRD8kHdOnQB4WRzpovn/eW2HdNYB/Fdk0
kIIinusi+Su1fo4YrxZwU/EU+RvJBRfye5hXfmQxpM5lobxkLk+gug/N/aE+kyDL
YKjHT9nPfxYrGtbKvHXtBZydmZbPQgytYPpgMsYF/rAQgA8peY2ZO11Y9m6X/olZ
RX/wuDb13k1WOE5wzYCaseNJ9OyTa0RMidgUGmHsfWiRV91qYNvXGDVJhbKamXBV
OEK9+Kl7PpyOESV2twqrtc0pekHAGH3ZxzmtPsI84o8yHt5alhGoXs2V
-----END CERTIFICATE-----";

        let root = unique_dir("spki-mismatch");
        let cnf = root.join("svc.cnf");
        let key_a = root.join("svc.key");
        let csr_a = root.join("svc.csr");
        let crt_b = root.join("svc.crt");
        write_sample_conf(&cnf, "svc.example.test");
        generate_key_and_csr(
            cnf.to_str().unwrap(),
            key_a.to_str().unwrap(),
            csr_a.to_str().unwrap(),
            "changeit",
        )
        .unwrap();

        fs::write(&crt_b, OTHER_CERT_PEM).unwrap();
        let inventory = WorkbenchInventory::scan(&root, &[], &[]);
        let ks = inventory
            .keysets
            .iter()
            .find(|k| k.stem == "svc")
            .expect("svc keyset");
        assert_eq!(ks.csr_cert_spki_match, Some(false));
        assert_eq!(ks.status, KeysetStatus::SpkiMismatch);

        let _ = fs::remove_dir_all(&root);
    }

    // Merge existing imports without showing missing artifacts as present (Jared GO, review #17).
    #[test]
    fn workbench_merges_imported_external_files_and_ignores_missing_ones() {
        let root = unique_dir("import-root");
        let external = unique_dir("import-ext");
        let ext_cnf = external.join("portal.cnf");
        let ext_key = external.join("portal.key");
        let ext_csr = external.join("portal.csr");
        let missing = external.join("deleted.crt");
        write_sample_conf(&ext_cnf, "portal.example.test");
        generate_key_and_csr(
            ext_cnf.to_str().unwrap(),
            ext_key.to_str().unwrap(),
            ext_csr.to_str().unwrap(),
            "changeit",
        )
        .unwrap();

        let imported = vec![
            ext_cnf.display().to_string(),
            ext_key.display().to_string(),
            ext_csr.display().to_string(),
            missing.display().to_string(),
        ];

        let inventory = WorkbenchInventory::scan_with_imports(&root, &imported, &[], &[]);
        assert_eq!(inventory.configs.len(), 1);
        assert_eq!(inventory.keysets.len(), 1);
        let ks = &inventory.keysets[0];
        assert_eq!(ks.common_name, "portal.example.test");
        assert_eq!(ks.directory, external.display().to_string());
        assert!(ks.artifacts.config.is_some());
        assert!(ks.artifacts.key.is_some());
        assert!(ks.artifacts.csr.is_some());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&external);
    }
}
