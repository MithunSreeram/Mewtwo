//! Compiling and checking scope rules must never panic, whatever the rule and URL pieces.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mewtwo_fast::scope::{Matcher, Rule, Url};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\0');
    let host_rule = parts.next().unwrap_or("").to_string();
    let path_rule = parts.next().unwrap_or("*").to_string();
    let host = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let port = data.first().map(|b| i64::from(*b) * 257);
    let Ok(rule) = Rule::compile((None, None, host_rule, port, path_rule)) else { return };
    let Ok(matcher) = Matcher::new(vec![], vec![rule]) else { return };
    let ip = data.get(1).map(|b| (4u8, u128::from(*b)));
    let _ = matcher.check(&Url { scheme: "https", host, ip, port, path });
});
