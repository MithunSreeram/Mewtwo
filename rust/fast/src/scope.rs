//! The scope matcher: the same decision as `guard.Scope.check`, with every rule compiled once.
//!
//! Python parses the URL once (with `urllib.parse`, so the parsing is exactly what the guard has
//! always used) and hands this code the pieces: scheme, host, IP, effective port and path. Rust
//! only does the matching, which is the part that cost the most with big imported scopes.

use regex::Regex;

use crate::glob;

/// What a rule's host part is: an IP range, or a shell-style host pattern.
enum Target {
    Net { version: u8, network: u128, mask: u128 },
    Glob { host: HostPattern, port: Option<i64>, path: Option<Regex> },
}

/// A host pattern. Most real scope rules are a plain host (`api.example.com`) or a star and a
/// plain suffix (`*.example.com`); those are checked with string comparisons, which give the
/// same answer as fnmatch and cost almost nothing. Anything else uses the full translation.
enum HostPattern {
    Exact(String),
    /// `*` followed by this text: fnmatch's `*` matches any characters, so this is "ends with".
    Suffix(String),
    Glob(Regex),
}

impl HostPattern {
    fn new(pattern: &str) -> Result<HostPattern, String> {
        let special = |c: char| matches!(c, '*' | '?' | '[');
        if !pattern.contains(special) {
            return Ok(HostPattern::Exact(pattern.to_string()));
        }
        if let Some(rest) = pattern.strip_prefix('*') {
            if !rest.contains(special) {
                return Ok(HostPattern::Suffix(rest.to_string()));
            }
        }
        Ok(HostPattern::Glob(glob::compile(pattern)?))
    }

    fn is_match(&self, host: &str) -> bool {
        match self {
            HostPattern::Exact(want) => host == want,
            HostPattern::Suffix(tail) => host.ends_with(tail.as_str()),
            HostPattern::Glob(re) => re.is_match(host),
        }
    }
}

/// One scope rule, compiled.
pub struct Rule {
    scheme: Option<String>,
    target: Target,
}

/// A rule as Python describes it: (scheme, ip network, host pattern, port, path pattern).
/// `net` is (ip version, network address, netmask) as integers.
pub type RuleSpec = (Option<String>, Option<(u8, u128, u128)>, String, Option<i64>, String);

impl Rule {
    pub fn compile(spec: RuleSpec) -> Result<Rule, String> {
        let (scheme, net, host, port, path) = spec;
        let target = match net {
            Some((version, network, mask)) => Target::Net { version, network, mask },
            None => {
                // "*" is how the guard spells "any path", and it skips the check entirely.
                let path = if path == "*" { None } else { Some(glob::compile(&path)?) };
                Target::Glob { host: HostPattern::new(&host)?, port, path }
            }
        };
        Ok(Rule { scheme, target })
    }
}

/// The URL, already split up by Python.
pub struct Url<'a> {
    pub scheme: &'a str,
    /// Lower-cased host name; empty when the URL has none.
    pub host: &'a str,
    /// The host as an IP address (version, value), if it is one.
    pub ip: Option<(u8, u128)>,
    /// The port the request would use. `None` means the URL's port is invalid and Python's
    /// `urlparse(url).port` would raise, so the caller must ask the Python matcher instead.
    pub port: Option<i64>,
    pub path: &'a str,
}

/// Python's matcher would raise here (an invalid port was needed), so it must decide.
pub struct NeedsPython;

/// Does `rule` cover `url`? Mirrors `guard.Rule.matches` line by line.
fn matches(rule: &Rule, url: &Url) -> Result<bool, NeedsPython> {
    if url.host.is_empty() {
        return Ok(false);
    }
    if let Some(scheme) = &rule.scheme {
        if url.scheme != scheme {
            return Ok(false);
        }
    }
    match &rule.target {
        Target::Net { version, network, mask } => Ok(match url.ip {
            // Same test as Python's `address in network`.
            Some((v, value)) => v == *version && (value & mask) == *network,
            None => false, // a host name never matches an IP range (no DNS lookups here)
        }),
        Target::Glob { host, port, path } => {
            if !host.is_match(url.host) {
                return Ok(false);
            }
            if let Some(want) = port {
                match url.port {
                    None => return Err(NeedsPython),
                    Some(got) if got != *want => return Ok(false),
                    Some(_) => {}
                }
            }
            Ok(match path {
                Some(p) => p.is_match(url.path),
                None => true,
            })
        }
    }
}

/// The outcome, as (code, rule index). Python turns it back into `guard.Scope.check`'s answer.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Decision {
    Denied(usize),
    Allowed(usize),
    NoAllowRules,
    NotCovered,
    AskPython,
}

pub struct Matcher {
    deny: Vec<Rule>,
    allow: Vec<Rule>,
}

impl Matcher {
    pub fn new(deny: Vec<Rule>, allow: Vec<Rule>) -> Result<Matcher, String> {
        Ok(Matcher { deny, allow })
    }

    /// Same order as Python: any out-of-scope rule wins, then the first in-scope rule.
    pub fn check(&self, url: &Url) -> Decision {
        match first_match(&self.deny, url) {
            Some(Ok(i)) => return Decision::Denied(i),
            Some(Err(NeedsPython)) => return Decision::AskPython,
            None => {}
        }
        if self.allow.is_empty() {
            return Decision::NoAllowRules;
        }
        match first_match(&self.allow, url) {
            Some(Ok(i)) => Decision::Allowed(i),
            Some(Err(NeedsPython)) => Decision::AskPython,
            None => Decision::NotCovered,
        }
    }
}

/// The first rule that covers `url`, in order, or the point where Python must take over.
fn first_match(rules: &[Rule], url: &Url) -> Option<Result<usize, NeedsPython>> {
    for (i, rule) in rules.iter().enumerate() {
        match matches(rule, url) {
            Ok(true) => return Some(Ok(i)),
            Ok(false) => {}
            Err(NeedsPython) => return Some(Err(NeedsPython)),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(host: &str, port: Option<i64>, path: &str) -> Rule {
        Rule::compile((None, None, host.into(), port, path.into())).unwrap()
    }

    fn url<'a>(host: &'a str, port: Option<i64>, path: &'a str) -> Url<'a> {
        Url { scheme: "https", host, ip: None, port, path }
    }

    #[test]
    fn deny_wins_over_allow() {
        let m = Matcher::new(
            vec![rule("admin.example.com", None, "*")],
            vec![rule("*.example.com", None, "*")],
        )
        .unwrap();
        assert_eq!(m.check(&url("admin.example.com", Some(443), "/")), Decision::Denied(0));
        assert_eq!(m.check(&url("www.example.com", Some(443), "/")), Decision::Allowed(0));
        assert_eq!(m.check(&url("example.org", Some(443), "/")), Decision::NotCovered);
    }

    #[test]
    fn plain_and_suffix_hosts_take_the_quick_path() {
        assert!(matches!(HostPattern::new("api.example.com").unwrap(), HostPattern::Exact(_)));
        assert!(matches!(HostPattern::new("*.example.com").unwrap(), HostPattern::Suffix(_)));
        assert!(matches!(HostPattern::new("*.ex?mple.com").unwrap(), HostPattern::Glob(_)));
        assert!(matches!(HostPattern::new("dev*.example.com").unwrap(), HostPattern::Glob(_)));
        let suffix = HostPattern::new("*.example.com").unwrap();
        assert!(suffix.is_match("a.example.com") && suffix.is_match(".example.com"));
        assert!(!suffix.is_match("example.com"));
    }

    #[test]
    fn empty_scope_allows_nothing() {
        let m = Matcher::new(vec![], vec![]).unwrap();
        assert_eq!(m.check(&url("example.com", Some(443), "/")), Decision::NoAllowRules);
    }

    #[test]
    fn invalid_port_goes_back_to_python() {
        let m = Matcher::new(vec![], vec![rule("example.com", Some(8443), "*")]).unwrap();
        assert_eq!(m.check(&url("example.com", None, "/")), Decision::AskPython);
        // A rule without a port never needs it.
        let m = Matcher::new(vec![], vec![rule("example.com", None, "*")]).unwrap();
        assert_eq!(m.check(&url("example.com", None, "/")), Decision::Allowed(0));
    }

    #[test]
    fn ip_ranges() {
        // 10.0.0.0/8
        let net = Rule::compile((
            None,
            Some((4, 10 << 24, 0xff00_0000)),
            "10.0.0.0/8".into(),
            None,
            "*".into(),
        ))
        .unwrap();
        let m = Matcher::new(vec![], vec![net]).unwrap();
        let inside = Url {
            scheme: "http",
            host: "10.1.2.3",
            ip: Some((4, (10 << 24) | 0x010203)),
            port: Some(80),
            path: "/",
        };
        let outside = Url {
            scheme: "http",
            host: "11.1.2.3",
            ip: Some((4, 11 << 24)),
            port: Some(80),
            path: "/",
        };
        let name = Url { scheme: "http", host: "ten.example", ip: None, port: Some(80), path: "/" };
        assert_eq!(m.check(&inside), Decision::Allowed(0));
        assert_eq!(m.check(&outside), Decision::NotCovered);
        assert_eq!(m.check(&name), Decision::NotCovered);
    }
}
