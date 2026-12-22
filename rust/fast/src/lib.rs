//! mewtwo_fast: optional Rust speed-ups for Mewtwo.
//!
//! Python imports this module if it is installed and uses its own code if not. It offers:
//!
//! * `RegexBank`: run a list of regexes over a big text (a JS bundle, an HTML page) in one call,
//!   with the GIL released. The `regex` crate runs in time linear in the input, so hostile
//!   JavaScript can't make a scan take minutes.
//! * `ScopeMatcher`: the scope guard's rule check with every rule compiled once.
//! * `glob_match`: Python's `fnmatch.fnmatchcase`, exposed so tests can compare the two.

pub mod glob;
pub mod scope;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use regex::{Regex, RegexSet};

/// Bumped when the Python-facing API changes, so an old build is ignored instead of misused.
const API_VERSION: u32 = 1;

/// A list of compiled regexes. Python translates its own patterns into `regex` crate syntax
/// before handing them over (see `mewtwo/fast.py`).
#[pyclass(frozen, module = "mewtwo_fast")]
struct RegexBank {
    regexes: Vec<Regex>,
    /// Finds which patterns appear at all in one pass, so the others are skipped.
    set: RegexSet,
}

/// Every match of `re` in `text`: capture group 1 if the pattern has one that took part in the
/// match, else the whole match. That is what the Python code reads from each match.
fn values(re: &Regex, text: &str) -> Vec<String> {
    re.captures_iter(text)
        .map(|caps| caps.get(1).or_else(|| caps.get(0)).map_or("", |m| m.as_str()).to_string())
        .collect()
}

#[pymethods]
impl RegexBank {
    #[new]
    fn new(patterns: Vec<String>) -> PyResult<Self> {
        let mut regexes = Vec::with_capacity(patterns.len());
        for p in &patterns {
            // `?` turns a compile error into a Python ValueError for the caller.
            regexes.push(Regex::new(p).map_err(|e| PyValueError::new_err(e.to_string()))?);
        }
        let set = RegexSet::new(&patterns).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(RegexBank { regexes, set })
    }

    fn __len__(&self) -> usize {
        self.regexes.len()
    }

    /// For every pattern, in order, the list of values it matched in `text`.
    fn scan(&self, py: Python<'_>, text: &str) -> Vec<Vec<String>> {
        // `detach` releases the GIL, so other Python threads (the dashboard) keep running.
        py.detach(|| {
            let present = self.set.matches(text);
            self.regexes
                .iter()
                .enumerate()
                .map(|(i, re)| if present.matched(i) { values(re, text) } else { Vec::new() })
                .collect()
        })
    }

    /// Every match of pattern `index`, as a list of all its groups (None for groups that took
    /// no part in the match). Group 0 is the whole match.
    fn captures(
        &self,
        py: Python<'_>,
        text: &str,
        index: usize,
    ) -> PyResult<Vec<Vec<Option<String>>>> {
        let re = self.regexes.get(index).ok_or_else(|| PyValueError::new_err("no such pattern"))?;
        Ok(py.detach(|| {
            re.captures_iter(text)
                .map(|caps| caps.iter().map(|g| g.map(|m| m.as_str().to_string())).collect())
                .collect()
        }))
    }
}

/// The guard's scope rules, compiled. Python builds it from `guard.Scope` and keeps the Python
/// matcher as the reference: it is used whenever this one can't answer.
#[pyclass(frozen, module = "mewtwo_fast")]
struct ScopeMatcher {
    inner: scope::Matcher,
}

#[pymethods]
impl ScopeMatcher {
    #[new]
    fn new(deny: Vec<scope::RuleSpec>, allow: Vec<scope::RuleSpec>) -> PyResult<Self> {
        let compile = |specs: Vec<scope::RuleSpec>| -> PyResult<Vec<scope::Rule>> {
            specs
                .into_iter()
                .map(|s| scope::Rule::compile(s).map_err(PyValueError::new_err))
                .collect()
        };
        let inner =
            scope::Matcher::new(compile(deny)?, compile(allow)?).map_err(PyValueError::new_err)?;
        Ok(ScopeMatcher { inner })
    }

    /// Returns (code, rule index): 0 denied, 1 allowed, 2 no in-scope rules, 3 not covered,
    /// 4 ask the Python matcher.
    #[pyo3(signature = (scheme, host, ip, port, path))]
    fn check(
        &self,
        scheme: &str,
        host: &str,
        ip: Option<(u8, u128)>,
        port: Option<i64>,
        path: &str,
    ) -> (u8, usize) {
        use scope::Decision::*;
        match self.inner.check(&scope::Url { scheme, host, ip, port, path }) {
            Denied(i) => (0, i),
            Allowed(i) => (1, i),
            NoAllowRules => (2, 0),
            NotCovered => (3, 0),
            AskPython => (4, 0),
        }
    }
}

/// `fnmatch.fnmatchcase(text, pattern)`. Raises ValueError where Python's version would raise.
#[pyfunction]
fn glob_match(pattern: &str, text: &str) -> PyResult<bool> {
    let re = glob::compile(pattern).map_err(PyValueError::new_err)?;
    Ok(re.is_match(text))
}

#[pymodule]
fn mewtwo_fast(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("API_VERSION", API_VERSION)?;
    m.add_class::<RegexBank>()?;
    m.add_class::<ScopeMatcher>()?;
    m.add_function(wrap_pyfunction!(glob_match, m)?)?;
    Ok(())
}
