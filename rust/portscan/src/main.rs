//! Command-line entry point. See `--help` and lib.rs for what the scanner does.

use std::process::ExitCode;
use std::sync::mpsc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use mewtwo_portscan::{
    parse_ports, probe, resolve, to_json_line, validate_host, PortResult, State,
};

const HELP: &str = "\
mewtwo-portscan: rate-limited TCP connect scan of one host

USAGE:
    mewtwo-portscan --host HOST [--ports SPEC] [--rate N] [--timeout-ms N] [--banner] [--json]
    mewtwo-portscan --expand [--ports SPEC]

OPTIONS:
    --host HOST        Host name or IP address to scan (one host per run)
    --ports SPEC       Ports: top100, top1000, 22,80,443, 8000-8100, or a mix (default: top100)
    --rate N           Most connection attempts per second (default: 5, max: 10000)
    --timeout-ms N     How long to wait for each connection (default: 1500)
    --banner           After connecting, wait briefly for the service's greeting
    --banner-ms N      How long to wait for that greeting (default: 500)
    --max-in-flight N  Most connections open at once (default: 32)
    --json             Print one JSON object per port instead of a table
    --expand           Print the port list SPEC stands for, comma-separated, and exit
    -h, --help         Show this help

Only scan hosts you are allowed to test. Mewtwo checks scope before it runs this.";

/// Everything the command line can set. `String` and `Option<String>` own their text, so this
/// struct can outlive the `args` vector it was built from.
struct Options {
    host: Option<String>,
    ports: String,
    rate: f64,
    timeout_ms: u64,
    banner: bool,
    banner_ms: u64,
    max_in_flight: usize,
    json: bool,
    expand: bool,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        host: None,
        ports: "top100".to_string(),
        rate: 5.0,
        timeout_ms: 1500,
        banner: false,
        banner_ms: 500,
        max_in_flight: 32,
        json: false,
        expand: false,
    };
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        // Flags that take a value read the next argument; `value()` fails if there is none.
        let mut value = || -> Result<String, String> {
            i += 1;
            args.get(i).cloned().ok_or(format!("{flag} needs a value."))
        };
        match flag {
            "--host" => opts.host = Some(value()?),
            "--ports" => opts.ports = value()?,
            "--rate" => opts.rate = parse_number(flag, &value()?)?,
            "--timeout-ms" => opts.timeout_ms = parse_number(flag, &value()?)? as u64,
            "--banner-ms" => opts.banner_ms = parse_number(flag, &value()?)? as u64,
            "--max-in-flight" => opts.max_in_flight = parse_number(flag, &value()?)? as usize,
            "--banner" => opts.banner = true,
            "--json" => opts.json = true,
            "--expand" => opts.expand = true,
            other => return Err(format!("Unknown option {other:?}. Try --help.")),
        }
        i += 1;
    }
    if !(opts.rate > 0.0 && opts.rate <= 10_000.0) {
        return Err("--rate must be more than 0 and at most 10000.".to_string());
    }
    if opts.timeout_ms == 0 || opts.timeout_ms > 60_000 {
        return Err("--timeout-ms must be from 1 to 60000.".to_string());
    }
    if opts.max_in_flight == 0 || opts.max_in_flight > 1024 {
        return Err("--max-in-flight must be from 1 to 1024.".to_string());
    }
    if opts.banner_ms > 10_000 {
        return Err("--banner-ms must be at most 10000.".to_string());
    }
    Ok(opts)
}

fn parse_number(flag: &str, text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(n) if n.is_finite() && n >= 0.0 => Ok(n),
        _ => Err(format!("{flag} needs a number, not {text:?}.")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("mewtwo-portscan: {message}");
            ExitCode::from(2)
        }
    }
}

/// The whole program. Every `?` hands an error message back to `main`, which prints it.
fn run(args: &[String]) -> Result<(), String> {
    let opts = parse_args(args)?;
    let ports = parse_ports(&opts.ports)?;

    if opts.expand {
        let list: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
        println!("{}", list.join(","));
        return Ok(());
    }

    let host = opts.host.as_deref().unwrap_or("");
    validate_host(host)?;
    let ip = resolve(host)?;

    let timeout = Duration::from_millis(opts.timeout_ms);
    let banner_wait =
        if opts.banner { Duration::from_millis(opts.banner_ms) } else { Duration::ZERO };
    // Attempt number k may start no earlier than k * interval after the first one.
    let interval = Duration::from_secs_f64(1.0 / opts.rate);
    let started = Instant::now();

    if !opts.json {
        println!("Scanning {host} ({ip}), {} ports, at most {} per second", ports.len(), opts.rate);
    }

    // Each connection attempt runs on its own thread, so a port that never answers (filtered)
    // doesn't hold up the next one. The rate limit decides when each attempt *starts*;
    // `max_in_flight` caps how many are open at once. Results come back over a channel
    // (Rust Book chapter 16) and are printed as they arrive, so the order can differ from the
    // port list.
    let (tx, rx) = mpsc::channel::<PortResult>();
    let mut in_flight = 0;
    let mut open = 0;
    let mut report = |result: PortResult| {
        if result.state == State::Open {
            open += 1;
        }
        if opts.json {
            println!("{}", to_json_line(host, ip, &result));
        } else if result.state == State::Open {
            println!("{:>5}/tcp  open  {}", result.port, result.banner);
        }
    };
    for (k, &port) in ports.iter().enumerate() {
        // Attempt number k may start no earlier than k * interval after the first one.
        let slot = started + interval.mul_f64(k as f64);
        let now = Instant::now();
        if slot > now {
            sleep(slot - now);
        }
        while in_flight >= opts.max_in_flight {
            // `recv` only fails once every sender is gone, which can't happen while we hold `tx`.
            let result = rx.recv().map_err(|e| e.to_string())?;
            in_flight -= 1;
            report(result);
        }
        // `tx.clone()` gives the new thread its own sender; `move` hands it (and the copies of
        // `ip`, `port` and the durations) to the thread, which owns them from then on.
        let tx = tx.clone();
        thread::spawn(move || {
            // If the receiver is gone the program is exiting anyway, so a failed send is fine.
            let _ = tx.send(probe(ip, port, timeout, banner_wait));
        });
        in_flight += 1;
        while let Ok(result) = rx.try_recv() {
            in_flight -= 1;
            report(result);
        }
    }
    // Drop our own sender: once every thread has sent its result and finished, the loop ends.
    drop(tx);
    for result in rx {
        report(result);
    }
    if !opts.json {
        println!(
            "{open} open of {} scanned in {:.1}s",
            ports.len(),
            started.elapsed().as_secs_f64()
        );
    }
    Ok(())
}
