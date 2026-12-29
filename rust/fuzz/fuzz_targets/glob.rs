//! The fnmatch translator must never panic, and whatever it accepts must compile and run.
//! Input: a pattern and a text, split at the first 0 byte.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mewtwo_fast::glob;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (pattern, subject) = text.split_once('\0').unwrap_or((&text, ""));
    if let Ok(source) = glob::translate(pattern) {
        let re = regex::Regex::new(&source).expect("an accepted pattern must compile");
        let _ = re.is_match(subject);
        // A pattern without wildcards or sets matches exactly itself.
        if !pattern.contains(['*', '?', '[']) {
            assert!(re.is_match(pattern), "{pattern:?} should match itself");
        }
        // A trailing star matches anything that starts with what comes before it.
        if let Some(prefix) = pattern.strip_suffix('*') {
            if !prefix.contains(['*', '?', '[']) {
                assert!(re.is_match(&format!("{prefix}{subject}")));
            }
        }
    }
});
