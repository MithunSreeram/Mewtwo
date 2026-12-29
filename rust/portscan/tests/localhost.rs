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
        // Windows retries a refused connection for about two seconds before reporting it, so
        // the timeout must be longer than that for the closed port to read as closed.
        .args(["--rate", "50", "--timeout-ms", "4000", "--banner", "--json"])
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

#[test]
fn slow_ports_are_tried_side_by_side() {
    // Ten listeners that accept but never speak. With --banner each attempt waits 500 ms for a
    // greeting, so one at a time would take 5 s; side by side it takes a little over 0.5 s.
    let listeners: Vec<TcpListener> =
        (0..10).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let ports: Vec<String> =
        listeners.iter().map(|l| l.local_addr().unwrap().port().to_string()).collect();
    let started = Instant::now();
    let out = scanner()
        .args(["--host", "127.0.0.1", "--ports", &ports.join(","), "--rate", "100"])
        .args(["--banner", "--banner-ms", "500", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.matches("\"state\": \"open\"").count(), 10, "{text}");
    assert!(started.elapsed() < Duration::from_millis(2500), "{:?}", started.elapsed());
    drop(listeners);
}

#[test]
fn max_in_flight_one_tries_ports_one_at_a_time() {
    let listeners: Vec<TcpListener> =
        (0..4).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let ports: Vec<String> =
        listeners.iter().map(|l| l.local_addr().unwrap().port().to_string()).collect();
    let started = Instant::now();
    let out = scanner()
        .args(["--host", "127.0.0.1", "--ports", &ports.join(","), "--rate", "100"])
        .args(["--banner", "--banner-ms", "300", "--max-in-flight", "1", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(started.elapsed() >= Duration::from_millis(1150), "{:?}", started.elapsed());
}
