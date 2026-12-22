//! mewtwo-portscan: a small TCP connect scanner.
//!
//! It does one thing: try to open a TCP connection to each port on one host, at most `rate`
//! attempts per second, and report each result as `open`, `closed` or `filtered`. It never sends
//! a byte to the target. With `--banner` it waits briefly for the service to speak first (SSH,
//! SMTP and FTP do) and reports what it said.
//!
//! Mewtwo's Python side decides *which* host and ports may be scanned (the scope guard) and writes
//! every attempt to the workspace's `requests.jsonl`. This binary only does the network part.
//!
//! Everything here uses the standard library only, so it can be read alongside chapters 1 to 3
//! of the Rust Book (variables, functions, loops, `match`), plus `Result` and `Vec` which come a
//! little later.

use std::io::{ErrorKind, Read};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The 100 TCP ports nmap scans with `--top-ports 100` (highest "open frequency" in nmap-services).
pub const TOP_100: [u16; 100] = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

/// Most ports one run may scan. A full 1-65535 sweep is allowed; this only stops a typo from
/// asking for something absurd like a million entries.
pub const MAX_PORTS: usize = 65_535;

/// What a connection attempt found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The connection was accepted.
    Open,
    /// The host answered with a reset: nothing listens there.
    Closed,
    /// No answer before the timeout (usually a firewall dropping packets).
    Filtered,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Open => "open",
            State::Closed => "closed",
            State::Filtered => "filtered",
        }
    }
}

/// One line of output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortResult {
    pub port: u16,
    pub state: State,
    pub banner: String,
    pub elapsed_ms: u128,
}

/// Turn a port list such as `top100`, `22,80,443` or `8000-8100,top100` into a sorted list
/// without duplicates. Returns an error message a person can act on.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports: Vec<u16> = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("top100") {
            ports.extend_from_slice(&TOP_100);
        } else if let Some((lo, hi)) = part.split_once('-') {
            let lo = parse_one_port(lo)?;
            let hi = parse_one_port(hi)?;
            if lo > hi {
                return Err(format!("The range {part} runs backwards; write it as {hi}-{lo}."));
            }
            ports.extend(lo..=hi);
        } else {
            ports.push(parse_one_port(part)?);
        }
        if ports.len() > MAX_PORTS * 2 {
            return Err("That port list is far too long.".to_string());
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("Give at least one port, e.g. --ports top100 or --ports 22,80,443.".to_string());
    }
    Ok(ports)
}

fn parse_one_port(text: &str) -> Result<u16, String> {
    // `parse::<u16>()` already refuses anything above 65535, so only 0 needs its own check.
    match text.trim().parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("{text:?} is not a port number from 1 to 65535.")),
        Ok(port) => Ok(port),
    }
}

/// Check the host the way a person typed it, before any DNS lookup.
pub fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("Give a host to scan with --host.".to_string());
    }
    if host.starts_with('-') {
        return Err("A host can't start with '-'.".to_string());
    }
    let bad = |c: char| c.is_whitespace() || c == '/' || c == '@' || c == '?' || c == '#';
    if host.chars().any(bad) {
        return Err("Give a bare host name or IP address, not a URL.".to_string());
    }
    Ok(())
}

/// Find the one address the scan will use. A host name is looked up once, so every port is tried
/// on the same address even if DNS changes halfway through.
pub fn resolve(host: &str) -> Result<IpAddr, String> {
    // `[2001:db8::1]` is how people write an IPv6 address next to a port; accept it bare too.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs =
        (bare, 0u16).to_socket_addrs().map_err(|e| format!("Could not resolve {host}: {e}"))?;
    match addrs.next() {
        Some(addr) => Ok(addr.ip()),
        None => Err(format!("{host} has no address.")),
    }
}

/// Try one port. `banner_wait` of zero means "don't wait for a greeting".
pub fn probe(ip: IpAddr, port: u16, timeout: Duration, banner_wait: Duration) -> PortResult {
    let started = std::time::Instant::now();
    let addr = SocketAddr::new(ip, port);
    let (state, banner) = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => (State::Open, read_banner(stream, banner_wait)),
        Err(e) => (state_for_error(e.kind()), String::new()),
    };
    PortResult { port, state, banner, elapsed_ms: started.elapsed().as_millis() }
}

/// How a failed connect maps to a state. Refused means a reset came back (closed); anything
/// else, a timeout or an unreachable network, means we heard nothing useful (filtered).
pub fn state_for_error(kind: ErrorKind) -> State {
    match kind {
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => State::Closed,
        _ => State::Filtered,
    }
}

/// Wait up to `wait` for the service to send its greeting, and keep at most 256 bytes of it.
/// The stream is closed when this function returns, because it owns `stream` and drops it.
fn read_banner(mut stream: TcpStream, wait: Duration) -> String {
    if wait.is_zero() || stream.set_read_timeout(Some(wait)).is_err() {
        return String::new();
    }
    let mut buf = [0u8; 256];
    match stream.read(&mut buf) {
        Ok(n) => clean_banner(&buf[..n]),
        Err(_) => String::new(),
    }
}

/// Banners are untrusted bytes from the target: keep printable ASCII, turn the rest into spaces.
pub fn clean_banner(bytes: &[u8]) -> String {
    let text: String = bytes
        .iter()
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { ' ' })
        .collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Write `text` as a JSON string, quotes included.
pub fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One JSON line, e.g. `{"host": "127.0.0.1", "ip": "127.0.0.1", "port": 22, "state": "open", ...}`.
pub fn to_json_line(host: &str, ip: IpAddr, r: &PortResult) -> String {
    format!(
        "{{\"host\": {}, \"ip\": {}, \"port\": {}, \"state\": {}, \"banner\": {}, \"elapsed_ms\": {}}}",
        json_string(host),
        json_string(&ip.to_string()),
        r.port,
        json_string(r.state.as_str()),
        json_string(&r.banner),
        r.elapsed_ms
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top100_has_100_sorted_unique_ports() {
        let mut v = TOP_100.to_vec();
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), 100);
        assert_eq!(parse_ports("top100").unwrap(), v);
    }

    #[test]
    fn parses_lists_and_ranges() {
        assert_eq!(parse_ports("443, 80,80-82").unwrap(), vec![80, 81, 82, 443]);
        let above_1024 = TOP_100.iter().filter(|&&p| p > 1024).count();
        assert_eq!(parse_ports("1-1024,top100").unwrap().len(), 1024 + above_1024);
    }

    #[test]
    fn refuses_bad_ports() {
        for bad in ["0", "65536", "http", "90-80", "", ",", "-5", "1-"] {
            assert!(parse_ports(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn refuses_urls_and_flags_as_hosts() {
        for bad in ["", "-iL", "http://x/", "a b", "user@host", "x?y"] {
            assert!(validate_host(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(validate_host("app.example.com").is_ok());
        assert!(validate_host("[2001:db8::1]").is_ok());
    }

    #[test]
    fn banner_is_made_safe() {
        assert_eq!(clean_banner(b"SSH-2.0-OpenSSH_9.6\r\n"), "SSH-2.0-OpenSSH_9.6");
        assert_eq!(clean_banner(b"\x1b[31mhi\x00there"), "[31mhi there");
    }

    #[test]
    fn json_escapes_untrusted_text() {
        assert_eq!(json_string("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\"");
    }

    #[test]
    fn errors_map_to_states() {
        assert_eq!(state_for_error(ErrorKind::ConnectionRefused), State::Closed);
        assert_eq!(state_for_error(ErrorKind::TimedOut), State::Filtered);
    }
}
