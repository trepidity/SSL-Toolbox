//! CLI-seam tests for `--fail-on` (EPV-REQ-003 AC-6, EPV-ADR-004).
//!
//! These drive the built binary against a loopback TLS server, because the
//! behavior at issue is the process exit status, which only the binary has.
//! Nothing leaves 127.0.0.1. The server presents a self-signed RSA-2048
//! certificate (an interim key under EPV-ADR-013). Key exchange and leaf
//! name/date fixtures isolate the findings that determine each verdict.
//! `--no-verify` skips chain trust validation only; ordinary fixtures have a
//! matching hostname and a valid time window, while retained-check cases vary them.

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslVersion};
use openssl::x509::{X509, X509NameBuilder};

const BINARY: &str = env!("CARGO_BIN_EXE_ssl-toolbox");
const HOST: &str = "127.0.0.1";

struct TestServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    /// Completes (or fails) each handshake and closes the connection.
    /// `groups` restricts the offered key exchange groups.
    fn start(groups: Option<&str>) -> Self {
        Self::start_with_certificate(HOST, -1, 1, |builder| {
            if let Some(groups) = groups {
                builder.set_groups_list(groups).unwrap();
            }
        })
    }

    /// Date bounds are ordered day offsets from now, avoiding boundary races.
    fn start_with_certificate(
        common_name: &str,
        not_before_days: i64,
        not_after_days: i64,
        configure: impl FnOnce(&mut SslContextBuilder),
    ) -> Self {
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
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(
            Asn1Time::from_unix(now + not_before_days * 86_400)
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        cert.set_not_after(
            Asn1Time::from_unix(now + not_after_days * 86_400)
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();

        let mut builder = SslContext::builder(SslMethod::tls_server()).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.set_private_key(&key).unwrap();
        configure(&mut builder);
        let ctx = builder.build();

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
                    let _ = Ssl::new(&ctx).unwrap().accept(stream);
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
        let _ = TcpStream::connect((HOST, self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn scratch_home(label: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("ssl-toolbox-failon-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create scratch home");
    path
}

/// Run `ssl-toolbox verify-https` in an empty working directory with a
/// scratch `HOME`, so no `.env` or real audit log is touched.
fn verify_https(label: &str, port: u16, extra: &[&str]) -> Output {
    let home = scratch_home(label);
    Command::new(BINARY)
        .args([
            "verify-https",
            "-H",
            HOST,
            "-p",
            &port.to_string(),
            "--no-verify",
        ])
        .args(extra)
        .current_dir(&home)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .expect("the ssl-toolbox binary should run")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// EPV-REQ-003 AC-6: the at-risk endpoint exits 3 with the flag and 0 without.
#[test]
fn fail_on_at_risk_exits_3_for_an_at_risk_endpoint_and_default_exits_0() {
    let server = TestServer::start(Some("X25519"));

    let flagged = verify_https("flagged", server.port, &["--fail-on", "at-risk"]);
    assert_eq!(flagged.status.code(), Some(3), "{}", stdout(&flagged));
    // The report is still rendered in full before the exit.
    assert!(stdout(&flagged).contains("Verdict:        AT RISK"));
    // EPV-ADR-030: `--no-verify` leaves the chain unchecked, and says so.
    assert!(stdout(&flagged).contains("Chain Valid:     not checked (--no-verify)"));
    assert!(stdout(&flagged).contains("Hostname Match: Pass"));

    let default = verify_https("default", server.port, &[]);
    assert_eq!(default.status.code(), Some(0), "{}", stdout(&default));
    assert!(stdout(&default).contains("Verdict:        AT RISK"));
}

/// EPV-SPEC-002: an AtRisk endpoint is at or above the `interim` threshold.
#[test]
fn fail_on_interim_also_exits_3_for_an_at_risk_endpoint() {
    let server = TestServer::start(Some("X25519"));

    let output = verify_https("interim-at-risk", server.port, &["--fail-on", "interim"]);

    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
}

/// EPV-SPEC-002: an Interim endpoint trips `interim` but not `at-risk`.
#[test]
fn fail_on_at_risk_passes_an_interim_endpoint_that_fail_on_interim_rejects() {
    let server = TestServer::start(None);

    let at_risk = verify_https("interim-vs-at-risk", server.port, &["--fail-on", "at-risk"]);
    assert_eq!(at_risk.status.code(), Some(0), "{}", stdout(&at_risk));
    assert!(stdout(&at_risk).contains("Verdict:        INTERIM"));

    let interim = verify_https("interim-vs-interim", server.port, &["--fail-on", "interim"]);
    assert_eq!(interim.status.code(), Some(3), "{}", stdout(&interim));
}

/// EPV-SPEC-106 V-5: each retained check can independently determine the
/// verdict and `--fail-on` exit, even though chain trust is skipped.
#[test]
fn no_verify_retained_failures_control_the_verdict_and_fail_on_exit_status() {
    let exit_cases: [(&str, &[&str], i32); 3] = [
        ("default", &[], 0),
        ("at-risk", &["--fail-on", "at-risk"], 3),
        ("interim", &["--fail-on", "interim"], 3),
    ];
    for (subject, common_name, not_before, not_after, failed_row, passing_row) in [
        (
            "hostname",
            "other.example",
            -1,
            1,
            "Hostname Match: FAIL",
            "Expiry Check:   Pass",
        ),
        (
            "expiry",
            HOST,
            -30,
            -1,
            "Expiry Check:   FAIL",
            "Hostname Match: Pass",
        ),
    ] {
        // Pin a modern hybrid connection so the retained validation failure,
        // rather than a classical/legacy connection, is the only Critical finding.
        let server =
            TestServer::start_with_certificate(common_name, not_before, not_after, |builder| {
                builder
                    .set_min_proto_version(Some(SslVersion::TLS1_3))
                    .unwrap();
                builder
                    .set_max_proto_version(Some(SslVersion::TLS1_3))
                    .unwrap();
                builder.set_groups_list("X25519MLKEM768").unwrap();
            });

        for (mode, extra, expected_code) in exit_cases {
            let label = format!("no-verify-{subject}-{mode}");
            let output = verify_https(&label, server.port, extra);
            let report = stdout(&output);
            assert_eq!(
                output.status.code(),
                Some(expected_code),
                "{label}: {report}"
            );
            assert!(report.contains("Verdict:        AT RISK"), "{report}");
            assert!(report.contains(failed_row), "{report}");
            assert!(report.contains(passing_row), "{report}");
            assert!(
                report.contains("Chain Valid:     not checked (--no-verify)"),
                "{report}"
            );
            let critical: Vec<_> = report
                .lines()
                .filter(|line| line.contains("[CRITICAL]"))
                .collect();
            assert_eq!(critical.len(), 1, "{report}");
            assert!(
                critical[0].contains(&format!("[CRITICAL] {subject}:")),
                "{report}"
            );
        }
    }
}

/// EPV-SPEC-002 Error Behavior: a failed connection under `--fail-on` is the
/// error path (exit 1), never a verdict and never exit 0.
#[test]
fn fail_on_with_a_failed_connection_exits_1() {
    let port = {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };

    let output = verify_https("refused", port, &["--fail-on", "at-risk"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(!stdout(&output).contains("Verdict:"));
}

/// EPV-ADR-021: a failed connection or handshake exits 1 for every verify
/// command, with or without `--fail-on`; no verdict is printed.
#[test]
fn every_verify_command_exits_1_on_a_failed_connection_without_fail_on() {
    let port = {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };

    for command in [
        "verify-https",
        "verify-ldaps",
        "verify-smtp",
        "verify-sql-server",
    ] {
        let home = scratch_home(command);
        let output = Command::new(BINARY)
            .args([command, "-H", HOST, "-p", &port.to_string(), "--no-verify"])
            .current_dir(&home)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .output()
            .expect("the ssl-toolbox binary should run");

        assert_eq!(
            output.status.code(),
            Some(1),
            "{command}: {}",
            stdout(&output)
        );
        assert!(!stdout(&output).contains("Verdict:"), "{command}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).is_empty(),
            "{command} prints the error"
        );
    }
}

/// EPV-ADR-021: a failed handshake (the peer accepts TCP and closes) exits 1.
#[test]
fn a_failed_handshake_exits_1_without_fail_on() {
    let listener = TcpListener::bind((HOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        // Accept and drop the connection without speaking TLS.
        for stream in listener.incoming().take(8) {
            drop(stream);
        }
    });

    let output = verify_https("handshake", port, &[]);

    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(!stdout(&output).contains("Verdict:"));
    drop(handle);
}

/// EPV-ADR-027: a report saved with `--out` is plain text; the terminal keeps
/// its colour.
#[test]
fn out_file_has_no_ansi_escape_sequences_but_terminal_output_does() {
    let server = TestServer::start(Some("X25519"));
    let home = scratch_home("out-plain");
    let out_path = home.join("report.txt");
    let out_arg = out_path.to_string_lossy().into_owned();

    let output = verify_https("out-plain-run", server.port, &["--out", &out_arg]);

    // `verify_https` uses its own scratch HOME and cwd; the path is absolute.
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let saved = std::fs::read_to_string(&out_path).expect("report file is written");
    assert!(saved.contains("Verdict:        AT RISK"), "{saved}");
    assert!(
        !saved.contains('\x1b'),
        "ANSI escape in --out file: {saved:?}"
    );
    assert!(
        stdout(&output).contains("\x1b["),
        "terminal output keeps colour"
    );
}

/// An unknown threshold is rejected by clap (exit 2), not silently ignored.
#[test]
fn fail_on_rejects_an_unknown_threshold() {
    let output = verify_https("bogus", 1, &["--fail-on", "never"]);

    assert_eq!(output.status.code(), Some(2));
}
