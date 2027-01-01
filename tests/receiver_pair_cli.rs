//! Pins the `--receiver-ipv6` command-line boundary (ADR-005) on the real
//! binary.
//!
//! The flag pairs the positional `SRTLA_HOST`, which must then be an IPv4
//! literal, with one native IPv6 literal on the shared `SRTLA_PORT`. A valid
//! pair dry-runs without any lookup. An invalid one is refused with exit 1
//! before anything is bound, spawned or written, so a supervisor gets a typed
//! refusal rather than a half-started stream.

use std::net::UdpSocket;
use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_srtla_send");

/// `main` returns `anyhow::Result`: a refusal exits 1, never clap's usage 2.
const FAILURE_CODE: i32 = 1;

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("RUST_LOG", "off")
        .output()
        .expect("spawn srtla_send")
}

fn ips_file(dir: &Path, contents: &str) -> String {
    let path = dir.join("ips.txt");
    std::fs::write(&path, contents).unwrap();
    path.to_str().unwrap().to_owned()
}

/// A port this test holds, so a listener bind by the binary would fail loudly.
fn held_port() -> (UdpSocket, String) {
    let held = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port().to_string();
    (held, port)
}

#[test]
fn a_pair_dry_run_lists_both_literals_without_a_lookup_or_a_bind() {
    let dir = tempfile::tempdir().unwrap();
    let ips = ips_file(dir.path(), "127.0.0.1\n::1\n");
    let (_held, port) = held_port();

    let out = run(&[
        &port,
        "127.0.0.1",
        "5000",
        &ips,
        "--receiver-ipv6",
        "::1",
        "--dry-run",
    ]);

    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains(
            "receiver pair is pinned and never looked up:\n  127.0.0.1:5000\n  [::1]:5000\n"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("source uplink IPs (2):"), "{stdout}");
}

#[test]
fn an_invalid_pair_is_refused_before_any_side_effect() {
    let cases = [
        (
            "receiver.invalid",
            "::1",
            "5000",
            "a hostname as SRTLA_HOST",
        ),
        ("::1", "::1", "5000", "an IPv6 SRTLA_HOST"),
        ("127.0.0.1", "[::1]", "5000", "a bracketed IPv6"),
        ("127.0.0.1", "fe80::1%lo", "5000", "an IPv6 zone"),
        ("127.0.0.1", "[::1]:5000", "5000", "an IPv6 with a port"),
        (
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "5000",
            "an IPv4-mapped IPv6",
        ),
        ("127.0.0.1", "127.0.0.1", "5000", "an IPv4 as the IPv6"),
        ("127.0.0.1", "localhost", "5000", "a hostname as the IPv6"),
        ("127.0.0.1", "::1", "0", "receiver port 0"),
    ];
    for (host, ipv6, receiver_port, case) in cases {
        let dir = tempfile::tempdir().unwrap();
        let ips = ips_file(dir.path(), "127.0.0.1\n::1\n");
        let control = dir.path().join("control.sock");
        let stats = dir.path().join("stats.json");
        let (_held, port) = held_port();

        let out = run(&[
            &port,
            host,
            receiver_port,
            &ips,
            "--receiver-ipv6",
            ipv6,
            "--control-socket",
            control.to_str().unwrap(),
            "--stats-file",
            stats.to_str().unwrap(),
        ]);

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(FAILURE_CODE), "{case}: {stderr}");
        assert!(stderr.contains("--receiver-ipv6"), "{case}: {stderr}");
        // A refusal after startup would name the held listener port instead.
        assert!(!stderr.contains("bind local SRT"), "{case}: {stderr}");
        assert!(!control.exists(), "{case}: control socket created");
        assert!(!stats.exists(), "{case}: stats file created");
    }
}

#[test]
fn a_pair_dry_run_refuses_a_hostname_instead_of_resolving_it() {
    let dir = tempfile::tempdir().unwrap();
    let ips = ips_file(dir.path(), "127.0.0.1\n");
    let (_held, port) = held_port();

    let out = run(&[
        &port,
        "receiver.invalid",
        "5000",
        &ips,
        "--receiver-ipv6",
        "::1",
        "--dry-run",
    ]);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(FAILURE_CODE), "{stderr}");
    assert!(stderr.contains("--receiver-ipv6"), "{stderr}");
    assert!(!stderr.contains("failed to resolve"), "{stderr}");
}

/// Writes to `/dev/full` fail, so neither the log (stdout) nor the error report
/// (stderr) can be written. The exit status must still carry the reason: 69
/// for a pair start that opens no uplink, 1 for a refused pair.
#[cfg(target_os = "linux")]
#[test]
fn the_exit_status_does_not_depend_on_writing_the_log_or_the_report() {
    let dir = tempfile::tempdir().unwrap();
    let ips = ips_file(dir.path(), "192.0.2.77\n2001:db8::77\n");
    for (ipv6, expected) in [("::1", 69), ("[::1]", 1)] {
        let full = || {
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap()
        };
        let status = Command::new(BIN)
            .args(["0", "127.0.0.1", "5000", &ips, "--receiver-ipv6", ipv6])
            .args(["--listen-addr", "127.0.0.1"])
            .env("RUST_LOG", "info")
            .stdin(std::process::Stdio::null())
            .stdout(full())
            .stderr(full())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(expected), "--receiver-ipv6 {ipv6}");
    }
}

/// The IPv4-literal rule belongs to the pair alone: without the flag an IPv6
/// receiver still dry-runs exactly as before.
#[test]
fn without_the_flag_an_ipv6_receiver_still_dry_runs() {
    let dir = tempfile::tempdir().unwrap();
    let ips = ips_file(dir.path(), "::1\n");
    let (_held, port) = held_port();

    let out = run(&[&port, "::1", "5000", &ips, "--dry-run"]);

    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("receiver [::1]:5000 resolves to 1 address(es):\n  [::1]:5000\n"),
        "{stdout}"
    );
}
