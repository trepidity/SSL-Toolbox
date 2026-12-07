//! Loopback integration tests for the probe handshakes (EPV-SPEC-001 V-2).
//!
//! Every server here listens on 127.0.0.1 only; nothing leaves the machine.

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::dh::Dh;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslVersion};
use openssl::x509::{X509, X509NameBuilder};
use ssl_toolbox_core::smtp::connect_and_check_smtp;
use ssl_toolbox_core::tls::{
    connect_and_check, probe_pq_groups, probe_protocol_cipher_support, probe_tls_versions,
};
use ssl_toolbox_core::{
    FindingCategory, FindingSeverity, PqStatus, RiskLevel, TlsVersionProbeResult,
};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

const HOST: &str = "127.0.0.1";
const HYBRID_GROUP: &str = "X25519MLKEM768";

fn self_signed_rsa() -> (X509, PKey<Private>) {
    // The CN is the loopback address the tests connect to, so the hostname
    // check passes unless a test says otherwise.
    self_signed_rsa_with(HOST, -1, 1)
}

/// A self-signed RSA-2048 certificate with an ordered validity interval,
/// expressed as day offsets from now so date-failure fixtures avoid clock edges.
fn self_signed_rsa_with(
    common_name: &str,
    not_before_days: i64,
    not_after_days: i64,
) -> (X509, PKey<Private>) {
    assert!(not_before_days < not_after_days);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .unwrap();
    let name = name.build();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(
            Asn1Time::from_unix(now + not_before_days * 86_400)
                .unwrap()
                .as_ref(),
        )
        .unwrap();
    builder
        .set_not_after(
            Asn1Time::from_unix(now + not_after_days * 86_400)
                .unwrap()
                .as_ref(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (builder.build(), key)
}

/// A TLS server on an ephemeral loopback port. It completes (or fails) each
/// handshake and closes the connection; it never sends application data.
struct TestServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start(configure: impl FnOnce(&mut SslContextBuilder)) -> Self {
        let (cert, key) = self_signed_rsa();
        Self::start_with_cert(cert, key, configure)
    }

    fn start_with_cert(
        cert: X509,
        key: PKey<Private>,
        configure: impl FnOnce(&mut SslContextBuilder),
    ) -> Self {
        let mut builder = SslContext::builder(SslMethod::tls_server()).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.set_private_key(&key).unwrap();
        configure(&mut builder);
        let ctx = builder.build();
        Self::serve(move |stream| {
            let ssl = Ssl::new(&ctx).unwrap();
            let _ = ssl.accept(stream);
        })
    }

    fn serve(handler: impl Fn(TcpStream) + Send + 'static) -> Self {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = stream {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    handler(stream);
                }
            }
        });
        TestServer {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock the accept loop so the thread can observe the stop flag.
        let _ = TcpStream::connect((HOST, self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// A server that drops the first `fail_first` connections before any TLS (a
/// transient failure) and then serves TLS from `configure`. Returns the server
/// and a counter of every accepted connection.
fn flaky_server(
    fail_first: usize,
    configure: impl FnOnce(&mut SslContextBuilder),
) -> (TestServer, Arc<AtomicUsize>) {
    let (cert, key) = self_signed_rsa();
    let mut builder = SslContext::builder(SslMethod::tls_server()).unwrap();
    builder.set_certificate(&cert).unwrap();
    builder.set_private_key(&key).unwrap();
    configure(&mut builder);
    let ctx = builder.build();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    let server = TestServer::serve(move |stream| {
        let seen = counter.fetch_add(1, Ordering::SeqCst) + 1;
        // The accept loop's own shutdown poke is not a client connection, so
        // tests read the counter before the server is dropped.
        if seen <= fail_first {
            drop(stream);
            return;
        }
        let _ = Ssl::new(&ctx).unwrap().accept(stream);
    });
    (server, connections)
}

fn legacy_level0(builder: &mut SslContextBuilder, version: SslVersion, ciphers: &str) {
    builder.set_security_level(0);
    builder.set_min_proto_version(Some(version)).unwrap();
    builder.set_max_proto_version(Some(version)).unwrap();
    builder.set_cipher_list(ciphers).unwrap();
}

fn version_pairs(results: &[TlsVersionProbeResult]) -> Vec<(&str, bool)> {
    results
        .iter()
        .map(|probe| (probe.label.as_str(), probe.supported))
        .collect()
}

/// EPV-REQ-001 AC-3.
#[test]
fn version_probe_reports_tls10_only_server_as_tls10_supported() {
    let server = TestServer::start(|b| legacy_level0(b, SslVersion::TLS1, "ALL:@SECLEVEL=0"));

    let results = probe_tls_versions(HOST, server.port);

    assert_eq!(
        version_pairs(&results),
        vec![
            ("TLS 1.0", true),
            ("TLS 1.1", false),
            ("TLS 1.2", false),
            ("TLS 1.3", false),
        ]
    );
}

#[test]
fn version_probe_reports_tls11_only_server() {
    let server = TestServer::start(|b| legacy_level0(b, SslVersion::TLS1_1, "ALL:@SECLEVEL=0"));

    let results = probe_tls_versions(HOST, server.port);

    assert_eq!(
        version_pairs(&results),
        vec![
            ("TLS 1.0", false),
            ("TLS 1.1", true),
            ("TLS 1.2", false),
            ("TLS 1.3", false),
        ]
    );
}

#[test]
fn cipher_scan_finds_the_suite_a_tls10_server_accepts() {
    let server =
        TestServer::start(|b| legacy_level0(b, SslVersion::TLS1, "AES128-SHA:@SECLEVEL=0"));
    let versions = probe_tls_versions(HOST, server.port);

    let scan = probe_protocol_cipher_support(HOST, server.port, &versions);

    let found: Vec<(&str, Vec<&str>)> = scan
        .iter()
        .map(|entry| {
            (
                entry.protocol.as_str(),
                entry
                    .supported_ciphers
                    .iter()
                    .map(|cipher| cipher.name.as_str())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        found,
        vec![
            ("TLS 1.0", vec!["TLS_RSA_WITH_AES_128_CBC_SHA"]),
            ("TLS 1.1", vec![]),
            ("TLS 1.2", vec![]),
            ("TLS 1.3", vec![]),
        ]
    );
}

/// EPV-REQ-001 FR-4: suites the default connector list and security level reject
/// (NULL encryption, anonymous key exchange) are found.
///
/// The vendored OpenSSL 3.5.5 is built without RC4, DES, 3DES, IDEA and SEED, so
/// those suites are unavailable locally (EPV-ADR-006, EPV-ADR-101); NULL and anonymous
/// suites are the weak suites it can speak.
#[test]
fn cipher_scan_finds_null_and_anonymous_suites() {
    let server = TestServer::start(|b| {
        legacy_level0(b, SslVersion::TLS1_2, "NULL-SHA:ADH-AES128-SHA:@SECLEVEL=0");
        // Anonymous DH needs server-side DH parameters.
        b.set_tmp_dh(&Dh::get_2048_256().unwrap()).unwrap();
    });
    let versions = probe_tls_versions(HOST, server.port);

    let scan = probe_protocol_cipher_support(HOST, server.port, &versions);

    let tls12 = scan
        .iter()
        .find(|entry| entry.protocol == "TLS 1.2")
        .unwrap();
    let found: Vec<(&str, i32)> = tls12
        .supported_ciphers
        .iter()
        .map(|cipher| (cipher.name.as_str(), cipher.bits))
        .collect();
    assert_eq!(
        found,
        vec![
            ("TLS_RSA_WITH_NULL_SHA", 0),
            ("TLS_DH_anon_WITH_AES_128_CBC_SHA", 128),
        ]
    );
}

const PQ_GROUPS_IN_ORDER: [&str; 6] = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
];

fn tls13_with_groups(builder: &mut SslContextBuilder, groups: &str) {
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    builder.set_groups_list(groups).unwrap();
}

/// EPV-REQ-002 AC-5.
#[test]
fn group_probe_reports_only_the_group_the_tls13_server_accepts() {
    let server = TestServer::start(|b| tls13_with_groups(b, HYBRID_GROUP));

    let probes = probe_pq_groups(HOST, server.port);

    let observed: Vec<(&str, bool)> = probes
        .iter()
        .map(|probe| (probe.group.as_str(), probe.supported))
        .collect();
    assert_eq!(
        observed,
        PQ_GROUPS_IN_ORDER
            .iter()
            .map(|group| (*group, *group == HYBRID_GROUP))
            .collect::<Vec<_>>()
    );
}

/// EPV-REQ-002 AC-5 (negotiated group and full-scan probes together).
#[test]
fn full_scan_reports_negotiated_hybrid_group_and_pq_readiness() {
    let server = TestServer::start(|b| tls13_with_groups(b, HYBRID_GROUP));

    let result = connect_and_check(HOST, server.port, false, true).unwrap();

    assert_eq!(result.key_exchange_group.as_deref(), Some(HYBRID_GROUP));
    let probes: Vec<(&str, bool)> = result
        .pq_group_probes
        .iter()
        .map(|probe| (probe.group.as_str(), probe.supported))
        .collect();
    assert_eq!(
        probes,
        PQ_GROUPS_IN_ORDER
            .iter()
            .map(|group| (*group, *group == HYBRID_GROUP))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        version_pairs(&result.version_support),
        vec![
            ("TLS 1.0", false),
            ("TLS 1.1", false),
            ("TLS 1.2", false),
            ("TLS 1.3", true),
        ]
    );
    assert_eq!(result.assessment.pq.key_exchange, PqStatus::Hybrid);
    assert_eq!(result.assessment.pq.key_exchange_detail, HYBRID_GROUP);
    // The self-signed RSA leaf keeps the endpoint from being PQ-safe.
    assert_eq!(result.assessment.pq.authentication, PqStatus::Vulnerable);
    assert!(!result.assessment.pq.pq_safe);
    let codes: Vec<(&str, FindingSeverity)> = result
        .assessment
        .findings
        .iter()
        .map(|finding| (finding.code.as_str(), finding.severity))
        .collect();
    assert_eq!(
        codes,
        vec![
            // EPV-ADR-002: the RSA-2048 leaf is interim (Warning), not Critical.
            ("INTERIM_CERTIFICATE_KEY", FindingSeverity::Warning),
            ("PQ_KEY_EXCHANGE", FindingSeverity::Info),
        ]
    );
}

/// EPV-SPEC-002 V-3, EPV-ADR-010: group probes run without `full_scan`.
#[test]
fn default_check_probes_pq_groups_without_full_scan() {
    let server = TestServer::start(|b| tls13_with_groups(b, HYBRID_GROUP));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert_eq!(result.key_exchange_group.as_deref(), Some(HYBRID_GROUP));
    let probes: Vec<(&str, bool)> = result
        .pq_group_probes
        .iter()
        .map(|probe| (probe.group.as_str(), probe.supported))
        .collect();
    assert_eq!(
        probes,
        PQ_GROUPS_IN_ORDER
            .iter()
            .map(|group| (*group, *group == HYBRID_GROUP))
            .collect::<Vec<_>>()
    );
    // The cipher scan stays a full-scan feature.
    assert!(result.cipher_scan.is_empty());
    assert_eq!(result.assessment.pq.key_exchange, PqStatus::Hybrid);
    // Hybrid key exchange, TLS 1.3 only; the RSA-2048 self-signed leaf is interim.
    assert_eq!(result.assessment.risk.level, RiskLevel::Interim);
    assert!(!result.assessment.risk.at_risk);
    assert_eq!(
        result.assessment.risk.reasons,
        vec!["INTERIM_CERTIFICATE_KEY leaf 127.0.0.1".to_string()]
    );
}

#[test]
fn classical_only_tls13_server_is_vulnerable_and_probes_find_no_pq_group() {
    let server = TestServer::start(|b| tls13_with_groups(b, "x25519"));

    let result = connect_and_check(HOST, server.port, false, true).unwrap();

    assert_eq!(result.key_exchange_group.as_deref(), Some("x25519"));
    assert!(result.pq_group_probes.iter().all(|probe| !probe.supported));
    assert_eq!(result.pq_group_probes.len(), PQ_GROUPS_IN_ORDER.len());
    assert_eq!(result.assessment.pq.key_exchange, PqStatus::Vulnerable);
    let classical: Vec<&str> = result
        .assessment
        .findings
        .iter()
        .filter(|finding| finding.code == "CLASSICAL_KEY_EXCHANGE")
        .map(|finding| finding.subject.as_str())
        .collect();
    assert_eq!(classical, vec!["x25519"]);
}

#[test]
fn tls12_server_without_tls13_gets_no_group_probes() {
    let server = TestServer::start(|b| {
        b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    });

    let result = connect_and_check(HOST, server.port, false, true).unwrap();

    assert!(result.pq_group_probes.is_empty());
    assert!(
        result
            .assessment
            .findings
            .iter()
            .any(|finding| finding.code == "NO_TLS13")
    );
}

/// Static RSA key exchange negotiates no group: `SSL_get0_group_name` is NULL.
#[test]
fn static_rsa_key_exchange_has_no_group() {
    let server = TestServer::start(|b| {
        b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        b.set_cipher_list("AES128-SHA").unwrap();
    });

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert_eq!(result.key_exchange_group, None);
    assert_eq!(result.cipher.name, "TLS_RSA_WITH_AES_128_CBC_SHA");
    assert_eq!(result.assessment.pq.key_exchange, PqStatus::Vulnerable);
    assert_eq!(
        result.assessment.pq.key_exchange_detail,
        "none (RSA key exchange)"
    );
}

/// EPV-SPEC-001 "SMTP result": standard cipher name and the negotiated group.
#[test]
fn smtp_result_uses_standard_cipher_name_and_records_group() {
    let (cert, key) = self_signed_rsa();
    let mut builder = SslContext::builder(SslMethod::tls_server()).unwrap();
    builder.set_certificate(&cert).unwrap();
    builder.set_private_key(&key).unwrap();
    tls13_with_groups(&mut builder, HYBRID_GROUP);
    let ctx = builder.build();
    let server = TestServer::serve(move |stream| {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream.try_clone().unwrap();
        let mut line = String::new();
        writer.write_all(b"220 test ESMTP\r\n").unwrap();
        reader.read_line(&mut line).unwrap(); // EHLO
        writer.write_all(b"250-test\r\n250 STARTTLS\r\n").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap(); // STARTTLS
        writer.write_all(b"220 go ahead\r\n").unwrap();
        let ssl = Ssl::new(&ctx).unwrap();
        let _ = ssl.accept(stream);
    });

    let result = connect_and_check_smtp(HOST, server.port, false).unwrap();

    assert_eq!(result.cipher.name, "TLS_AES_256_GCM_SHA384");
    assert_eq!(result.cipher.protocol, "TLSv1.3");
    assert_eq!(result.key_exchange_group.as_deref(), Some(HYBRID_GROUP));
    assert_eq!(result.assessment.pq.key_exchange, PqStatus::Hybrid);
    assert!(result.pq_group_probes.is_empty());
    // EPV-ADR-030: no chain validation requested, hostname and expiry still run.
    let validation = result.validation.expect("validation is Some");
    assert!(validation.hostname_match.is_some());
    assert!(validation.expiry_check.is_some());
    assert!(validation.chain_valid.is_none());
}

/// EPV-ADR-008: an endpoint the default client cannot reach is still assessed.
#[test]
fn tls10_only_endpoint_is_assessed_and_flagged_legacy_only() {
    let server = TestServer::start(|b| legacy_level0(b, SslVersion::TLS1, "ALL:@SECLEVEL=0"));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert_eq!(result.cipher.protocol, "TLSv1");
    assert_eq!(
        version_pairs(&result.version_support),
        vec![
            ("TLS 1.0", true),
            ("TLS 1.1", false),
            ("TLS 1.2", false),
            ("TLS 1.3", false),
        ]
    );
    let protocol_findings: Vec<(&str, FindingSeverity, &str)> = result
        .assessment
        .findings
        .iter()
        .filter(|finding| finding.category == FindingCategory::Protocol)
        .map(|finding| {
            (
                finding.code.as_str(),
                finding.severity,
                finding.subject.as_str(),
            )
        })
        .collect();
    let endpoint = format!("{HOST}:{}", server.port);
    assert_eq!(
        protocol_findings,
        vec![
            ("LEGACY_PROTOCOL", FindingSeverity::Critical, "TLS 1.0"),
            (
                "LEGACY_ONLY_ENDPOINT",
                FindingSeverity::Critical,
                endpoint.as_str()
            ),
            ("NO_TLS13", FindingSeverity::Warning, "TLS 1.3"),
        ]
    );
    let only = result
        .assessment
        .findings
        .iter()
        .find(|finding| finding.code == "LEGACY_ONLY_ENDPOINT")
        .unwrap();
    assert_eq!(
        only.message,
        "A default modern client (OpenSSL 3.5) cannot connect; the endpoint only accepted legacy protocol or cipher settings."
    );
    // The verdict is recomputed after the fallback finding is added.
    assert_eq!(result.assessment.risk.level, RiskLevel::AtRisk);
    assert!(result.assessment.risk.at_risk);
    assert!(
        result
            .assessment
            .risk
            .reasons
            .contains(&format!("LEGACY_ONLY_ENDPOINT {endpoint}"))
    );
}

#[test]
fn normal_tls13_server_has_no_legacy_only_finding() {
    let server = TestServer::start(|b| tls13_with_groups(b, HYBRID_GROUP));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert!(
        !result
            .assessment
            .findings
            .iter()
            .any(|finding| finding.code == "LEGACY_ONLY_ENDPOINT")
    );
}

#[test]
fn unreachable_endpoint_returns_the_original_default_handshake_error() {
    let port = {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };

    let error = connect_and_check(HOST, port, false, false).unwrap_err();

    assert_eq!(error.to_string(), "Failed to connect to endpoint");
}

/// EPV-ADR-023: a transient default-handshake failure is retried with the
/// default profile; the successful retry is assessed with no legacy finding.
#[test]
fn transient_default_failure_is_retried_and_is_not_legacy_only() {
    let (server, _) = flaky_server(1, |b| tls13_with_groups(b, HYBRID_GROUP));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert_eq!(result.cipher.protocol, "TLSv1.3");
    assert!(
        !result
            .assessment
            .findings
            .iter()
            .any(|finding| finding.code == "LEGACY_ONLY_ENDPOINT"),
        "{:?}",
        result.assessment.findings
    );
}

/// EPV-ADR-023: only when the default profile fails twice does the fallback run
/// and `LEGACY_ONLY_ENDPOINT` apply.
#[test]
fn legacy_only_endpoint_requires_two_default_failures() {
    let (server, _) = flaky_server(2, |b| tls13_with_groups(b, HYBRID_GROUP));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert!(
        result
            .assessment
            .findings
            .iter()
            .any(|finding| finding.code == "LEGACY_ONLY_ENDPOINT")
    );
}

/// EPV-ADR-024: a negotiated TLS 1.3 session proves TLS 1.3 support and the
/// negotiated group is recorded supported, with no handshake for either. One
/// default handshake, three version probes (TLS 1.0-1.2), five group probes.
#[test]
fn negotiated_tls13_and_group_are_recorded_without_probe_handshakes() {
    let (server, connections) = flaky_server(0, |b| tls13_with_groups(b, HYBRID_GROUP));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert_eq!(
        version_pairs(&result.version_support),
        vec![
            ("TLS 1.0", false),
            ("TLS 1.1", false),
            ("TLS 1.2", false),
            ("TLS 1.3", true),
        ]
    );
    let probes: Vec<(&str, bool)> = result
        .pq_group_probes
        .iter()
        .map(|probe| (probe.group.as_str(), probe.supported))
        .collect();
    assert_eq!(
        probes,
        PQ_GROUPS_IN_ORDER
            .iter()
            .map(|group| (*group, *group == HYBRID_GROUP))
            .collect::<Vec<_>>()
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1 + 3 + 5);
    assert!(
        !result
            .assessment
            .findings
            .iter()
            .any(|finding| finding.code == "NO_TLS13")
    );
}

/// EPV-ADR-024: a negotiated classical group is not a PQ probe target, so all
/// six probes still run.
#[test]
fn negotiated_classical_group_still_runs_every_group_probe() {
    let (server, connections) = flaky_server(0, |b| tls13_with_groups(b, "x25519"));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert_eq!(result.pq_group_probes.len(), PQ_GROUPS_IN_ORDER.len());
    assert_eq!(connections.load(Ordering::SeqCst), 1 + 3 + 6);
}

/// EPV-ADR-025: a TLS 1.2 DHE connection records the server's DH size and is
/// reported as `DHE <bits>`; 2048 bits is below the interim floor.
#[test]
fn tls12_dhe_records_peer_temp_key_bits() {
    let server = TestServer::start(|b| {
        b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        b.set_cipher_list("DHE-RSA-AES128-GCM-SHA256").unwrap();
        b.set_tmp_dh(&Dh::get_2048_256().unwrap()).unwrap();
    });

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    assert_eq!(result.key_exchange_group, None);
    assert_eq!(result.peer_temp_key_bits, Some(2048));
    assert_eq!(result.assessment.pq.key_exchange_detail, "DHE 2048");
    assert!(
        result.assessment.findings.iter().any(|finding| {
            finding.code == "CLASSICAL_KEY_EXCHANGE" && finding.subject == "DHE"
        })
    );
}

/// EPV-ADR-025: TLS 1.3 and static RSA connections record no ephemeral size.
#[test]
fn tls13_and_static_rsa_record_no_peer_temp_key_bits() {
    let tls13 = TestServer::start(|b| tls13_with_groups(b, HYBRID_GROUP));
    let result = connect_and_check(HOST, tls13.port, false, false).unwrap();
    assert_eq!(result.peer_temp_key_bits, None);

    let rsa = TestServer::start(|b| {
        b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        b.set_cipher_list("AES128-SHA").unwrap();
    });
    let result = connect_and_check(HOST, rsa.port, false, false).unwrap();
    assert_eq!(result.peer_temp_key_bits, None);
}

fn certificate_invalid_subjects(result: &ssl_toolbox_core::TlsCheckResult) -> Vec<&str> {
    result
        .assessment
        .findings
        .iter()
        .filter(|finding| finding.code == "CERTIFICATE_INVALID")
        .map(|finding| finding.subject.as_str())
        .collect()
}

/// EPV-ADR-030: with validation not requested for the chain (`--no-verify`),
/// hostname and expiry are still checked and reported; the chain check is absent.
#[test]
fn no_verify_skips_the_chain_check_only() {
    let (cert, key) = self_signed_rsa_with("other.example", -1, 1);
    let server = TestServer::start_with_cert(cert, key, |b| tls13_with_groups(b, HYBRID_GROUP));

    let skipped = connect_and_check(HOST, server.port, false, false).unwrap();
    let validation = skipped.validation.as_ref().expect("validation is Some");
    assert!(!validation.hostname_match.as_ref().unwrap().passed);
    assert!(validation.expiry_check.as_ref().unwrap().passed);
    assert!(validation.chain_valid.is_none());
    assert_eq!(certificate_invalid_subjects(&skipped), vec!["hostname"]);

    // The GUI receives a validation object with two check objects and an explicit
    // null chain member, not an omitted member or an absent validation object.
    let serialized = serde_json::to_value(&skipped).unwrap();
    let serialized_validation = serialized["validation"]
        .as_object()
        .expect("serialized validation is an object");
    assert!(serialized_validation["hostname_match"].is_object());
    assert_eq!(serialized_validation["hostname_match"]["passed"], false);
    assert!(serialized_validation["expiry_check"].is_object());
    assert_eq!(serialized_validation["expiry_check"]["passed"], true);
    assert_eq!(
        serialized_validation.get("chain_valid"),
        Some(&serde_json::Value::Null)
    );

    let verified = connect_and_check(HOST, server.port, true, false).unwrap();
    let validation = verified.validation.as_ref().unwrap();
    assert!(!validation.chain_valid.as_ref().unwrap().passed);
    assert_eq!(
        certificate_invalid_subjects(&verified),
        vec!["hostname", "chain"]
    );
}

/// EPV-ADR-030 / EPV-SPEC-106 V-2: an expired certificate is reported under
/// `--no-verify`, for expiry but not for chain.
#[test]
fn no_verify_reports_an_expired_certificate() {
    assert_no_verify_validity_failure(-30, -1, "expired (ended ");
}

/// The retained expiry check also evaluates notBefore, using the real peer
/// certificate rather than a synthetic failed-check message.
#[test]
fn no_verify_reports_a_not_yet_valid_certificate() {
    assert_no_verify_validity_failure(1, 30, "not yet valid (starts ");
}

fn assert_no_verify_validity_failure(
    not_before_days: i64,
    not_after_days: i64,
    expected_message: &str,
) {
    let (cert, key) = self_signed_rsa_with(HOST, not_before_days, not_after_days);
    let server = TestServer::start_with_cert(cert, key, |b| tls13_with_groups(b, HYBRID_GROUP));

    let result = connect_and_check(HOST, server.port, false, false).unwrap();

    let validation = result.validation.as_ref().expect("validation is Some");
    assert!(validation.hostname_match.as_ref().unwrap().passed);
    let expiry = validation.expiry_check.as_ref().unwrap();
    assert!(!expiry.passed);
    assert!(expiry.message.starts_with(expected_message), "{expiry:?}");
    assert!(validation.chain_valid.is_none());
    assert_eq!(certificate_invalid_subjects(&result), vec!["expiry"]);
    let finding = result
        .assessment
        .findings
        .iter()
        .find(|finding| finding.code == "CERTIFICATE_INVALID")
        .unwrap();
    assert_eq!(finding.severity, FindingSeverity::Critical);
    assert_eq!(finding.category, FindingCategory::Certificate);
    assert_eq!(finding.message, expiry.message);
    assert_eq!(result.assessment.risk.level, RiskLevel::AtRisk);
    assert!(result.assessment.risk.at_risk);
    assert_eq!(
        result.assessment.risk.reasons,
        vec!["CERTIFICATE_INVALID expiry"]
    );
}
