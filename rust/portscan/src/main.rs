//! Command-line entry point. See `--help` and lib.rs for what the scanner does.

use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, Instant};

use mewtwo_portscan::{parse_ports, probe, resolve, to_json_line, validate_host, State};

const HELP: &str = "\
mewtwo-portscan: rate-limited TCP connect scan of one host

USAGE:
    mewtwo-portscan --host HOST [--ports SPEC] [--rate N] [--timeout-ms N] [--banner] [--json]
    mewtwo-portscan --expand [--ports SPEC]

OPTIONS:
    --host HOST        Host name or IP address to scan (one host per run)
    --ports SPEC       Ports: top100, 22,80,443, 8000-8100, or a mix (default: top100)
    --rate N           Most connection attempts per second (default: 5, max: 10000)
    --timeout-ms N     How long to wait for each connection (default: 1500)
    --banner           After connecting, wait briefly for the service's greeting
    --banner-ms N      How long to wait for that greeting (default: 500)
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
    let mut open = 0;

    if !opts.json {
        println!("Scanning {host} ({ip}), {} ports, at most {} per second", ports.len(), opts.rate);
    }
    for (k, &port) in ports.iter().enumerate() {
        let slot = started + interval.mul_f64(k as f64);
        let now = Instant::now();
        if slot > now {
            sleep(slot - now);
        }
        let result = probe(ip, port, timeout, banner_wait);
        if result.state == State::Open {
            open += 1;
        }
        if opts.json {
            println!("{}", to_json_line(host, ip, &result));
        } else if result.state == State::Open {
            println!("{:>5}/tcp  open  {}", result.port, result.banner);
        }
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
