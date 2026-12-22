//! End-to-end tests against listeners this test opens on 127.0.0.1. Nothing leaves the machine.

use std::io::Write;
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

fn scanner() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mewtwo-portscan"))
}

/// A port that was free a moment ago: bind it, note the number, and close it again.
fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn finds_open_and_closed_ports_with_banner() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().port();
    // Act like an SSH server: greet whoever connects.
    thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let _ = conn.write_all(b"SSH-2.0-LabServer\r\n");
        }
    });
    let closed = closed_port();

    let out = scanner()
        .args(["--host", "127.0.0.1", "--ports", &format!("{open},{closed}")])
        .args(["--rate", "50", "--timeout-ms", "1000", "--banner", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    let open_line = lines.iter().find(|l| l.contains(&format!("\"port\": {open},"))).unwrap();
    assert!(open_line.contains("\"state\": \"open\""), "{open_line}");
    assert!(open_line.contains("\"banner\": \"SSH-2.0-LabServer\""), "{open_line}");
    let closed_line = lines.iter().find(|l| l.contains(&format!("\"port\": {closed},"))).unwrap();
    assert!(closed_line.contains("\"state\": \"closed\""), "{closed_line}");
}

#[test]
fn keeps_to_the_rate_limit() {
    // 6 attempts at 10 per second must take at least 0.5 s (the first starts at once).
    let ports: Vec<String> = (0..6).map(|_| closed_port().to_string()).collect();
    let started = Instant::now();
    let out = scanner()
        .args(["--host", "127.0.0.1", "--ports", &ports.join(","), "--rate", "10", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(started.elapsed() >= Duration::from_millis(480), "{:?}", started.elapsed());
}

#[test]
fn expand_prints_ports_without_touching_the_network() {
    let out = scanner().args(["--expand", "--ports", "443,80-82"]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "80,81,82,443");
}

#[test]
fn refuses_bad_input_with_exit_code_2() {
    for args in [
        vec!["--host", "http://example.com/"],
        vec!["--host", "-iL"],
        vec!["--host", "127.0.0.1", "--ports", "0"],
        vec!["--host", "127.0.0.1", "--rate", "0"],
        vec!["--host", "127.0.0.1", "--surprise"],
    ] {
        let out = scanner().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}
