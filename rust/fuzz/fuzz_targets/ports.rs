//! The port-list parser must never panic, and any list it accepts must be sorted, unique,
//! non-empty and within 1-65535.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mewtwo_portscan::parse_ports;

fuzz_target!(|data: &[u8]| {
    let spec = String::from_utf8_lossy(data);
    if let Ok(ports) = parse_ports(&spec) {
        assert!(!ports.is_empty());
        assert!(ports.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
        assert!(ports.iter().all(|&p| p >= 1));
    }
});
