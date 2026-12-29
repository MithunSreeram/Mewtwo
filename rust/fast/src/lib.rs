//! mewtwo_fast: optional Rust speed-ups for Mewtwo.
//!
//! Python imports this module if it is installed and uses its own code if not. It offers:
//!
//! * `RegexBank`: run a list of regexes over a big text (a JS bundle, an HTML page) in one call,
//!   with the GIL released. The `regex` crate runs in time linear in the input, so hostile
//!   JavaScript can't make a scan take minutes.
//! * `ScopeMatcher`: the scope guard's rule check with every rule compiled once.
//! * `glob_match`: Python's `fnmatch.fnmatchcase`, exposed so tests can compare the two.
//!
//! The Python bindings live in `python.rs` behind the `python` feature (on by default). The
//! matching code in `glob.rs` and `scope.rs` doesn't need Python, so the fuzz targets build
//! without it.

pub mod glob;
#[cfg(feature = "python")]
mod python;
pub mod scope;
