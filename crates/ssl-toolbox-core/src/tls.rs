use anyhow::{Context, Result};
use foreign_types::ForeignTypeRef;
use openssl::ssl::{
    SslCipherRef, SslConnector, SslConnectorBuilder, SslMethod, SslRef, SslVerifyMode, SslVersion,
};
use std::ffi::CStr;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::assessment::{add_finding, assess, legacy_only_endpoint_finding};
use crate::validation::validate_peer_cert;
use crate::x509_utils::{collect_peer_chain_report, x509_to_cert_details, x509_to_pem_string};
use crate::{
    CipherInfo, KeyExchangeGroupProbe, TlsCheckResult, TlsCipherScanResult, TlsVersionProbeResult,
};

/// Cipher list for version probes (TLS <= 1.2): every suite OpenSSL can speak,
/// including NULL and anonymous ones, at security level 0 (EPV-ADR-003).
const PROBE_CIPHER_LIST: &str = "ALL:COMPLEMENTOFALL:@SECLEVEL=0";

/// ML-KEM groups probed one at a time on every HTTPS/LDAPS check (EPV-ADR-001,
/// EPV-ADR-010).
const PQ_GROUPS: [&str; 6] = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
];

const TLS10_TLS11_CIPHERS: &[&str] = &[
    "ECDHE-ECDSA-AES256-SHA",
    "ECDHE-RSA-AES256-SHA",
    "DHE-RSA-AES256-SHA",
    "DHE-DSS-AES256-SHA",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA",
    "DHE-RSA-AES128-SHA",
    "DHE-DSS-AES128-SHA",
    "AES256-SHA",
    "AES128-SHA",
    "DES-CBC3-SHA",
    // Weak suites a server may still accept; the locally-testable filter drops
    // what the vendored OpenSSL was built without.
    "RC4-SHA",
    "RC4-MD5",
    "ECDHE-RSA-RC4-SHA",
    "ECDHE-ECDSA-RC4-SHA",
    "DES-CBC-SHA",
    "EDH-RSA-DES-CBC-SHA",
    "EDH-RSA-DES-CBC3-SHA",
    "ECDHE-RSA-DES-CBC3-SHA",
    "IDEA-CBC-SHA",
    "SEED-SHA",
    "NULL-SHA",
    "NULL-MD5",
    "EXP-RC4-MD5",
    "EXP-DES-CBC-SHA",
    "ADH-AES128-SHA",
    "AECDH-AES128-SHA",
];

const TLS12_CIPHERS: &[&str] = &[
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-DSS-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-DSS-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-SHA384",
    "ECDHE-RSA-AES256-SHA384",
    "DHE-RSA-AES256-SHA256",
    "DHE-DSS-AES256-SHA256",
    "ECDHE-ECDSA-AES128-SHA256",
    "ECDHE-RSA-AES128-SHA256",
    "DHE-RSA-AES128-SHA256",
    "DHE-DSS-AES128-SHA256",
    "AES256-GCM-SHA384",
    "AES128-GCM-SHA256",
    "AES256-SHA256",
    "AES128-SHA256",
    "AES256-SHA",
    "AES128-SHA",
    "DES-CBC3-SHA",
    // Weak suites a server may still accept (see TLS10_TLS11_CIPHERS).
    "RC4-SHA",
    "RC4-MD5",
    "ECDHE-RSA-RC4-SHA",
    "ECDHE-ECDSA-RC4-SHA",
    "DES-CBC-SHA",
    "EDH-RSA-DES-CBC-SHA",
    "EDH-RSA-DES-CBC3-SHA",
    "ECDHE-RSA-DES-CBC3-SHA",
    "IDEA-CBC-SHA",
    "SEED-SHA",
    "NULL-SHA",
    "NULL-MD5",
    "NULL-SHA256",
    "EXP-RC4-MD5",
    "EXP-DES-CBC-SHA",
    "ADH-AES128-SHA",
    "ADH-AES256-GCM-SHA384",
    "AECDH-AES128-SHA",
];

const TLS13_CIPHERS: &[&str] = &[
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
];

#[derive(Clone, Copy)]
struct ProtocolScanProfile {
    label: &'static str,
    version: SslVersion,
    ciphers: &'static [&'static str],
    is_tls13: bool,
}

/// Perform a TLS handshake with specified version constraints.
/// Returns the SSL stream on success.
///
/// This is the default handshake: library defaults, so what it negotiates is
/// what a normal client on the same OpenSSL gets. Probes use `probe_builder`.
pub fn perform_tls_handshake(
    host: &str,
    port: u16,
    min_version: Option<SslVersion>,
    max_version: Option<SslVersion>,
    verify: bool,
) -> Result<openssl::ssl::SslStream<TcpStream>> {
    let builder = default_builder(min_version, max_version, verify)?;
    handshake(host, port, builder)
}

/// The default-profile connector behind [`perform_tls_handshake`].
fn default_builder(
    min_version: Option<SslVersion>,
    max_version: Option<SslVersion>,
    verify: bool,
) -> Result<SslConnectorBuilder> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).context("Failed to create SSL connector")?;

    if !verify {
        builder.set_verify(SslVerifyMode::NONE);
    }

    if let Some(min) = min_version {
        builder
            .set_min_proto_version(Some(min))
            .context("Failed to set min TLS version")?;
    }
    if let Some(max) = max_version {
        builder
            .set_max_proto_version(Some(max))
            .context("Failed to set max TLS version")?;
    }

    Ok(builder)
}

/// A connector for probe handshakes: no verification, security level 0 so legacy
/// protocols and weak suites are reachable, pinned to a single protocol version
/// (EPV-ADR-003). No application data is ever sent.
fn probe_builder(version: SslVersion) -> Result<SslConnectorBuilder> {
    let mut builder = legacy_builder()?;
    builder
        .set_min_proto_version(Some(version))
        .context("Failed to set min TLS version")?;
    builder
        .set_max_proto_version(Some(version))
        .context("Failed to set max TLS version")?;
    Ok(builder)
}

/// The probe profile with no version pinned: no verification, security level 0.
fn legacy_builder() -> Result<SslConnectorBuilder> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).context("Failed to create SSL connector")?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_security_level(0);
    Ok(builder)
}

/// Retry handshake for an endpoint the default client could not reach
/// (EPV-ADR-008): probe profile, permissive cipher list, TLS 1.3 defaults.
fn legacy_fallback_handshake(host: &str, port: u16) -> Result<openssl::ssl::SslStream<TcpStream>> {
    let mut builder = legacy_builder()?;
    builder
        .set_cipher_list(PROBE_CIPHER_LIST)
        .context("Failed to set probe cipher list")?;
    handshake(host, port, builder)
}

/// Why a handshake failed, by whether the TLS handshake had started.
enum HandshakeFailure {
    /// DNS resolution, TCP connect or its timeout (EPV-ADR-023).
    BeforeTls(anyhow::Error),
    /// The connection was made and the TLS handshake failed.
    Tls(anyhow::Error),
}

impl HandshakeFailure {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::BeforeTls(error) | Self::Tls(error) => error,
        }
    }
}

/// The default handshake, retried once when the TLS handshake fails
/// (EPV-ADR-023). A failure before the TLS handshake starts (DNS, TCP connect or
/// its timeout) is returned at once: a retry would only repeat the wait.
/// `Ok(Err(_))` is a failure to hand to the fallback; `Err(_)` ends the check.
fn default_handshake_with_retry(
    host: &str,
    port: u16,
) -> Result<std::result::Result<openssl::ssl::SslStream<TcpStream>, anyhow::Error>> {
    let attempt = || {
        default_builder(None, None, false)
            .map_err(HandshakeFailure::BeforeTls)
            .and_then(|builder| handshake_staged(host, port, builder))
    };
    match attempt() {
        Ok(stream) => Ok(Ok(stream)),
        Err(HandshakeFailure::BeforeTls(error)) => Err(error),
        Err(HandshakeFailure::Tls(first_error)) => match attempt() {
            Ok(stream) => Ok(Ok(stream)),
            Err(HandshakeFailure::BeforeTls(error)) => Err(error),
            Err(HandshakeFailure::Tls(_)) => Ok(Err(first_error)),
        },
    }
}

fn handshake(
    host: &str,
    port: u16,
    builder: SslConnectorBuilder,
) -> Result<openssl::ssl::SslStream<TcpStream>> {
    handshake_staged(host, port, builder).map_err(HandshakeFailure::into_error)
}

fn handshake_staged(
    host: &str,
    port: u16,
    builder: SslConnectorBuilder,
) -> std::result::Result<openssl::ssl::SslStream<TcpStream>, HandshakeFailure> {
    let connector = builder.build();

    let addr = socket_addr_target(host, port);
    let tcp = connect_tcp(&addr).map_err(HandshakeFailure::BeforeTls)?;

    let connect_host = host.trim_matches(|ch| ch == '[' || ch == ']');

    connector
        .connect(connect_host, tcp)
        .context(format!("TLS handshake with {} failed", addr))
        .map_err(HandshakeFailure::Tls)
}

/// Resolve `addr` and open the TCP connection with the read/write timeouts set.
fn connect_tcp(addr: &str) -> Result<TcpStream> {
    #[cfg(test)]
    tests::note_connect_attempt(addr);

    let socket_addr = addr
        .to_socket_addrs()
        .context(format!("Failed to resolve {}", addr))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("No addresses found for {}", addr))?;

    let tcp = TcpStream::connect_timeout(&socket_addr, Duration::from_secs(10))
        .context(format!("TCP connection to {} timed out", addr))?;

    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    Ok(tcp)
}

fn socket_addr_target(host: &str, port: u16) -> String {
    let host = host.trim_matches(|ch| ch == '[' || ch == ']');
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Probe which TLS versions the server supports.
///
/// Runs at security level 0 with a permissive cipher list so TLS 1.0/1.1 and weak
/// suites are detected rather than refused by this client (EPV-ADR-003).
pub fn probe_tls_versions(host: &str, port: u16) -> Vec<TlsVersionProbeResult> {
    probe_versions(host, port, None)
}

/// [`probe_tls_versions`], except that `proven` (a profile label the default
/// handshake already negotiated) is recorded supported without a handshake
/// (EPV-ADR-024).
fn probe_versions(host: &str, port: u16, proven: Option<&str>) -> Vec<TlsVersionProbeResult> {
    let mut results = Vec::new();
    for profile in protocol_scan_profiles() {
        let supported = proven == Some(profile.label)
            || probe_builder(profile.version)
                .and_then(|mut builder| {
                    builder
                        .set_cipher_list(PROBE_CIPHER_LIST)
                        .context("Failed to set probe cipher list")?;
                    handshake(host, port, builder)
                })
                .is_ok();
        results.push(TlsVersionProbeResult {
            label: profile.label.to_string(),
            supported,
        });
    }
    results
}

/// Probe each ML-KEM key exchange group alone, in a TLS 1.3-pinned handshake.
///
/// A group the vendored OpenSSL does not know is omitted from the result.
pub fn probe_pq_groups(host: &str, port: u16) -> Vec<KeyExchangeGroupProbe> {
    probe_groups(host, port, None)
}

/// [`probe_pq_groups`], except that `negotiated` (the group the default
/// handshake selected) is recorded supported without a handshake (EPV-ADR-024).
fn probe_groups(host: &str, port: u16, negotiated: Option<&str>) -> Vec<KeyExchangeGroupProbe> {
    PQ_GROUPS
        .iter()
        .filter_map(|group| {
            if negotiated.is_some_and(|known| known.eq_ignore_ascii_case(group)) {
                return Some(KeyExchangeGroupProbe {
                    group: (*group).to_string(),
                    supported: true,
                });
            }
            let mut builder = probe_builder(SslVersion::TLS1_3).ok()?;
            builder.set_groups_list(group).ok()?;
            Some(KeyExchangeGroupProbe {
                group: (*group).to_string(),
                supported: handshake(host, port, builder).is_ok(),
            })
        })
        .collect()
}

/// Connect to a TLS endpoint, extract cipher/cert/version info and validate the
/// certificate. `verify` turns on chain (trust) validation; the hostname and
/// expiry checks always run (EPV-ADR-030).
pub fn connect_and_check(
    host: &str,
    port: u16,
    verify: bool,
    full_scan: bool,
) -> Result<TlsCheckResult> {
    // Default handshake (let OpenSSL negotiate best available)
    // Always connect without verification for probing; we do validation separately
    let (ssl_stream, legacy_only) = match default_handshake_with_retry(host, port)
        // A connect failure (DNS, TCP) ends the check at once (EPV-ADR-023).
        .map_err(|error| error.context("Failed to connect to endpoint"))?
    {
        Ok(stream) => (stream, false),
        // EPV-ADR-023: only a second default failure reaches the probe-profile
        // fallback, and only then is the endpoint legacy-only.
        Err(default_error) => match legacy_fallback_handshake(host, port) {
            Ok(stream) => (stream, true),
            // Both failed: report the default handshake's error.
            Err(_) => return Err(default_error.context("Failed to connect to endpoint")),
        },
    };

    let mut result = build_result_from_tls_stream(&ssl_stream, host, port, verify)?;

    // A negotiated TLS 1.3 session proves TLS 1.3 support and its group is
    // supported, so neither is probed again (EPV-ADR-024).
    let negotiated_tls13 = result.cipher.protocol == "TLSv1.3";
    let version_support = probe_versions(host, port, negotiated_tls13.then_some("TLS 1.3"));
    let tls13_supported = version_support
        .iter()
        .any(|probe| probe.label == "TLS 1.3" && probe.supported);
    // Group probes are cheap and answer the PQ question, so they run on every
    // check (EPV-ADR-010); the ~40-handshake cipher scan stays full-scan only.
    let pq_group_probes = if tls13_supported {
        probe_groups(host, port, result.key_exchange_group.as_deref())
    } else {
        Vec::new()
    };
    let cipher_scan = if full_scan {
        probe_protocol_cipher_support(host, port, &version_support)
    } else {
        Vec::new()
    };
    result.version_support = version_support;
    result.cipher_scan = cipher_scan;
    result.pq_group_probes = pq_group_probes;
    result.assessment = assess(&result);
    if legacy_only {
        add_finding(
            &mut result.assessment,
            legacy_only_endpoint_finding(host, port),
        );
    }
    Ok(result)
}

/// Extract certificate and negotiated-cipher details from an established TLS
/// stream and assess them. For protocols with no probes (SMTP, SQL Server) this is
/// the complete result.
pub(crate) fn check_result_from_tls_stream<S: Read + Write>(
    ssl_stream: &openssl::ssl::SslStream<S>,
    host: &str,
    port: u16,
    verify: bool,
) -> Result<TlsCheckResult> {
    let mut result = build_result_from_tls_stream(ssl_stream, host, port, verify)?;
    result.assessment = assess(&result);
    Ok(result)
}

/// The raw facts of a handshake, with probe fields empty and no assessment.
fn build_result_from_tls_stream<S: Read + Write>(
    ssl_stream: &openssl::ssl::SslStream<S>,
    host: &str,
    port: u16,
    verify: bool,
) -> Result<TlsCheckResult> {
    let ssl = ssl_stream.ssl();
    let cipher = current_cipher_info(ssl);

    let peer_chain = collect_peer_chain_report(ssl);
    let cert_chain = peer_chain
        .chain
        .iter()
        .map(|cert| x509_to_cert_details(cert.as_ref()))
        .collect();
    let cert_chain_pem = peer_chain
        .chain
        .iter()
        .map(|cert| x509_to_pem_string(cert.as_ref()))
        .collect::<Result<Vec<_>>>()?;

    // `verify` is the chain (trust) check only; hostname and expiry always run
    // (EPV-ADR-030).
    let validation = Some(validate_peer_cert(ssl, host, verify));

    Ok(TlsCheckResult {
        host: host.to_string(),
        port,
        cipher,
        cert_chain,
        cert_chain_pem,
        version_support: Vec::new(),
        cipher_scan: Vec::new(),
        validation,
        chain_sent_out_of_order: peer_chain.sent_out_of_order,
        key_exchange_group: negotiated_group(ssl),
        pq_group_probes: Vec::new(),
        peer_temp_key_bits: peer_temp_key_bits(ssl),
        assessment: Default::default(),
    })
}

fn protocol_scan_profiles() -> Vec<ProtocolScanProfile> {
    vec![
        ProtocolScanProfile {
            label: "TLS 1.0",
            version: SslVersion::TLS1,
            ciphers: TLS10_TLS11_CIPHERS,
            is_tls13: false,
        },
        ProtocolScanProfile {
            label: "TLS 1.1",
            version: SslVersion::TLS1_1,
            ciphers: TLS10_TLS11_CIPHERS,
            is_tls13: false,
        },
        ProtocolScanProfile {
            label: "TLS 1.2",
            version: SslVersion::TLS1_2,
            ciphers: TLS12_CIPHERS,
            is_tls13: false,
        },
        ProtocolScanProfile {
            label: "TLS 1.3",
            version: SslVersion::TLS1_3,
            ciphers: TLS13_CIPHERS,
            is_tls13: true,
        },
    ]
}

/// The key exchange group the handshake negotiated (`SSL_get0_group_name`), or
/// `None` when OpenSSL reports none, as with static RSA key exchange.
fn negotiated_group(ssl: &SslRef) -> Option<String> {
    // SAFETY: `ssl.as_ptr()` is a valid `SSL*` for the lifetime of `ssl`.
    // `SSL_get0_group_name` only reads the session and returns either NULL or a
    // NUL-terminated string owned by OpenSSL that lives at least as long as the
    // group table; it is copied into an owned `String` before the borrow ends.
    unsafe {
        let name = openssl_sys::SSL_get0_group_name(ssl.as_ptr());
        (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned())
    }
}

/// The server's ephemeral key size for a TLS 1.2 or older connection
/// (EPV-ADR-025). TLS 1.3 reports its key exchange as a group, and static RSA
/// key exchange has no ephemeral key.
fn peer_temp_key_bits(ssl: &SslRef) -> Option<u32> {
    if ssl.version_str() == "TLSv1.3" {
        return None;
    }
    ssl.peer_tmp_key().ok().map(|key| key.bits())
}

fn current_cipher_info(ssl: &SslRef) -> CipherInfo {
    if let Some(current) = ssl.current_cipher() {
        cipher_info_from_ref(ssl, current)
    } else {
        CipherInfo {
            name: "Unknown".to_string(),
            bits: 0,
            protocol: ssl.version_str().to_string(),
        }
    }
}

fn cipher_info_from_ref(ssl: &SslRef, cipher: &SslCipherRef) -> CipherInfo {
    let name = cipher
        .standard_name()
        .unwrap_or_else(|| cipher.name())
        .to_string();

    CipherInfo {
        name,
        bits: cipher.bits().secret,
        protocol: ssl.version_str().to_string(),
    }
}

/// The suites in `ciphers` this OpenSSL build can load, at security level 0 so
/// weak suites are judged by what the build contains rather than by the default
/// security level.
fn locally_testable_ciphers(ciphers: &[&'static str], is_tls13: bool) -> Vec<&'static str> {
    let Ok(mut builder) = SslConnector::builder(SslMethod::tls()) else {
        return Vec::new();
    };
    builder.set_security_level(0);

    ciphers
        .iter()
        .copied()
        .filter(|cipher| {
            if is_tls13 {
                builder.set_ciphersuites(cipher).is_ok()
            } else {
                builder.set_cipher_list(cipher).is_ok()
            }
        })
        .collect()
}

/// Test each locally-loadable suite per protocol the server supports.
pub fn probe_protocol_cipher_support(
    host: &str,
    port: u16,
    version_support: &[TlsVersionProbeResult],
) -> Vec<TlsCipherScanResult> {
    let mut results = Vec::new();

    for profile in protocol_scan_profiles() {
        let testable = locally_testable_ciphers(profile.ciphers, profile.is_tls13);
        let protocol_supported = version_support
            .iter()
            .find(|probe| probe.label == profile.label)
            .map(|probe| probe.supported)
            .unwrap_or(false);

        let mut supported_ciphers = Vec::new();
        if protocol_supported {
            for cipher in &testable {
                let handshake = probe_builder(profile.version).and_then(|mut builder| {
                    if profile.is_tls13 {
                        builder
                            .set_ciphersuites(cipher)
                            .context("Failed to set TLS 1.3 cipher suite")?;
                    } else {
                        builder
                            .set_cipher_list(cipher)
                            .context("Failed to set TLS cipher suite")?;
                    }
                    handshake(host, port, builder)
                });

                if let Ok(ssl_stream) = handshake {
                    supported_ciphers.push(current_cipher_info(ssl_stream.ssl()));
                }
            }
        }

        results.push(TlsCipherScanResult {
            protocol: profile.label.to_string(),
            tested_cipher_count: testable.len(),
            supported_ciphers,
        });
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::sync::Mutex;

    static CONNECT_ATTEMPTS: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);

    /// Called by `connect_tcp` in test builds: counts TCP connect attempts per
    /// address so a test can prove how many were made.
    pub(super) fn note_connect_attempt(addr: &str) {
        let mut attempts = CONNECT_ATTEMPTS.lock().unwrap();
        *attempts
            .get_or_insert_with(HashMap::new)
            .entry(addr.to_string())
            .or_default() += 1;
    }

    fn attempts(addr: &str) -> usize {
        CONNECT_ATTEMPTS
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|map| map.get(addr).copied())
            .unwrap_or(0)
    }

    /// EPV-ADR-023: a closed port fails before the TLS handshake, so the check
    /// ends after one connect attempt: no default retry, no fallback.
    #[test]
    fn connect_failure_is_returned_after_one_attempt() {
        let port = {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        let addr = format!("127.0.0.1:{port}");

        let error = connect_and_check("127.0.0.1", port, false, false).unwrap_err();

        assert_eq!(attempts(&addr), 1);
        assert_eq!(error.to_string(), "Failed to connect to endpoint");
        let chain = format!("{error:#}");
        assert!(chain.contains("TCP connection to"), "{chain}");
    }

    /// EPV-ADR-023: a TLS failure (the peer accepts then closes) gets the retry
    /// and the fallback: default, default again, fallback.
    #[test]
    fn tls_failure_makes_default_retry_and_fallback_attempts() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(3) {
                drop(stream);
            }
        });
        let addr = format!("127.0.0.1:{port}");

        let error = connect_and_check("127.0.0.1", port, false, false).unwrap_err();
        handle.join().unwrap();

        assert_eq!(attempts(&addr), 3);
        assert_eq!(error.to_string(), "Failed to connect to endpoint");
    }
}
