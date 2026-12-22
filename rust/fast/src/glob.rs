//! Python's `fnmatch.fnmatchcase`, rebuilt on the `regex` crate.
//!
//! The scope guard matches hosts and paths with `fnmatch.fnmatchcase`. To give exactly the same
//! answers, this file follows CPython's `fnmatch._translate` step by step (it is the same in
//! Python 3.10 to 3.13), then reads the character class it builds the way Python's `re` module
//! would. Anything Python would raise an error on comes back as `Err`, and the caller then uses
//! the Python matcher instead, so the two can never quietly disagree.

use regex::Regex;

/// Compile one shell-style pattern (`*.example.com`, `/api/[a-z]*`) into an anchored regex.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    let source = translate(pattern)?;
    Regex::new(&source).map_err(|e| e.to_string())
}

/// Shell pattern -> regex source text for the `regex` crate, matching the whole string.
pub fn translate(pattern: &str) -> Result<String, String> {
    let pat: Vec<char> = pattern.chars().collect();
    let n = pat.len();
    // (?s): `*` and `?` match newlines too, as in Python's translation.
    let mut out = String::from("(?s)\\A(?:");
    let mut last_was_star = false;
    let mut i = 0;
    while i < n {
        let c = pat[i];
        i += 1;
        if c == '*' {
            // Several stars in a row mean the same as one.
            if !last_was_star {
                out.push_str(".*");
            }
            last_was_star = true;
            continue;
        }
        last_was_star = false;
        match c {
            '?' => out.push('.'),
            '[' => {
                // Find the closing bracket the way fnmatch does: a ']' right after '[' or '[!'
                // is part of the set, not its end.
                let mut j = i;
                if j < n && pat[j] == '!' {
                    j += 1;
                }
                if j < n && pat[j] == ']' {
                    j += 1;
                }
                while j < n && pat[j] != ']' {
                    j += 1;
                }
                if j >= n {
                    out.push_str("\\["); // no closing bracket: a literal '['
                    continue;
                }
                let stuff = class_stuff(&pat, i, j)?;
                i = j + 1;
                out.push_str(&class_to_regex(&stuff)?);
            }
            other => out.push_str(&regex::escape(other.encode_utf8(&mut [0u8; 4]))),
        }
    }
    out.push_str(")\\z");
    Ok(out)
}

/// The text CPython puts between `[` and `]` for the set `pat[i..j]`, with the same escaping.
fn class_stuff(pat: &[char], start: usize, j: usize) -> Result<Vec<char>, String> {
    let set = &pat[start..j];
    let mut stuff: Vec<char> = Vec::new();
    if !set.contains(&'-') {
        for &c in set {
            push_escaped(&mut stuff, c, false);
        }
    } else {
        // Split at the hyphens that make ranges, exactly like fnmatch's `chunks` loop.
        let mut chunks: Vec<Vec<char>> = Vec::new();
        let mut i = start;
        let mut k = if pat[i] == '!' { i + 2 } else { i + 1 };
        while let Some(hyphen) = (k..j).find(|&x| pat[x] == '-') {
            chunks.push(pat[i..hyphen].to_vec());
            i = hyphen + 1;
            k = hyphen + 3;
        }
        let last = &pat[i..j];
        if !last.is_empty() {
            chunks.push(last.to_vec());
        } else {
            chunks.last_mut().ok_or("empty set")?.push('-');
        }
        // Drop empty ranges such as `z-a`, from the end backwards, as fnmatch does.
        for k in (1..chunks.len()).rev() {
            let prev_last = *chunks[k - 1].last().ok_or("Python would raise IndexError")?;
            let next_first = *chunks[k].first().ok_or("Python would raise IndexError")?;
            if prev_last > next_first {
                let mut merged = chunks[k - 1][..chunks[k - 1].len() - 1].to_vec();
                merged.extend_from_slice(&chunks[k][1..]);
                chunks[k - 1] = merged;
                chunks.remove(k);
            }
        }
        for (n, chunk) in chunks.iter().enumerate() {
            if n > 0 {
                stuff.push('-'); // the hyphens between chunks are the ranges
            }
            for &c in chunk {
                push_escaped(&mut stuff, c, true);
            }
        }
    }
    // fnmatch also escapes the set operators & ~ | (each one, not only doubled ones).
    let mut escaped = Vec::with_capacity(stuff.len());
    for c in stuff {
        if matches!(c, '&' | '~' | '|') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    Ok(escaped)
}

fn push_escaped(out: &mut Vec<char>, c: char, escape_hyphen: bool) {
    if c == '\\' || (escape_hyphen && c == '-') {
        out.push('\\');
    }
    out.push(c);
}

/// Turn fnmatch's class text into a class for the `regex` crate, reading it the way Python's
/// `re` parser (sre_parse) reads `[...]`.
fn class_to_regex(stuff: &[char]) -> Result<String, String> {
    if stuff.is_empty() {
        return Ok(NEVER.to_string()); // fnmatch writes (?!): never matches
    }
    if stuff == ['!'] {
        return Ok(".".to_string()); // negated empty set: any one character
    }
    let mut body: Vec<char> = Vec::with_capacity(stuff.len() + 1);
    let mut negate = false;
    if stuff[0] == '!' {
        negate = true;
        body.extend_from_slice(&stuff[1..]);
    } else {
        if stuff[0] == '^' || stuff[0] == '[' {
            body.push('\\');
        }
        body.extend_from_slice(stuff);
    }

    // Tokens: (is_escape, char). Python's tokenizer pairs a backslash with the next character.
    let mut tokens: Vec<(bool, char)> = Vec::new();
    let mut it = body.iter().copied();
    while let Some(c) = it.next() {
        if c == '\\' {
            let next = it.next().ok_or("bad escape at end of set")?;
            if next.is_ascii_alphanumeric() {
                return Err(format!("Python's re would read \\{next} as a special escape"));
            }
            tokens.push((true, next));
        } else {
            tokens.push((false, c));
        }
    }

    // The `]` that closes the set in Python's pattern text. Keeping it as a token lets a range
    // such as `a-` see it, as sre_parse does.
    tokens.push((false, ']'));

    // sre_parse's loop. The set ends at the first unescaped ']' once it holds an item.
    let mut items: Vec<(char, char)> = Vec::new();
    let mut pos = 0;
    loop {
        let (escaped, this) = *tokens.get(pos).ok_or("unterminated set")?;
        pos += 1;
        if !escaped && this == ']' && !items.is_empty() {
            break;
        }
        // A plain '-' token right after means a range (an escaped "\-" doesn't).
        if tokens.get(pos) == Some(&(false, '-')) {
            let (that_escaped, that) = *tokens.get(pos + 1).ok_or("unterminated set")?;
            pos += 2;
            if !that_escaped && that == ']' {
                items.push((this, this));
                items.push(('-', '-'));
                break;
            }
            if that < this {
                return Err(format!("bad character range {this}-{that}"));
            }
            items.push((this, that));
        } else {
            items.push((this, this));
        }
    }
    if pos != tokens.len() {
        // The set closed before fnmatch's own ']'. fnmatch never writes that, and Python would
        // read the rest as pattern text, so refuse rather than guess.
        return Err("unexpected ']' inside set".into());
    }
    if items.is_empty() {
        return Err("empty set".into());
    }
    let mut class = String::from(if negate { "[^" } else { "[" });
    for (lo, hi) in items {
        if lo == hi {
            class.push_str(&format!("\\x{{{:X}}}", lo as u32));
        } else {
            class.push_str(&format!("\\x{{{:X}}}-\\x{{{:X}}}", lo as u32, hi as u32));
        }
    }
    class.push(']');
    Ok(class)
}

/// A class no character is in.
const NEVER: &str = "[^\\x{0}-\\x{10FFFF}]";

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pattern: &str, text: &str) -> bool {
        compile(pattern).unwrap().is_match(text)
    }

    #[test]
    fn stars_and_question_marks() {
        assert!(m("*.example.com", "a.b.example.com"));
        assert!(!m("*.example.com", "example.com"));
        assert!(m("/api/*", "/api/v1/users"));
        assert!(m("a?c", "abc"));
        assert!(m("a*", "a\nb"), "* matches newlines, like Python");
        assert!(!m("a.c", "abc"), "a dot is literal");
    }

    #[test]
    fn character_sets() {
        assert!(m("[a-c]x", "bx"));
        assert!(!m("[!a-c]x", "bx"));
        assert!(m("[]]", "]"));
        assert!(m("[!]]", "a"));
        assert!(m("[a-]", "-"));
        assert!(m("[", "["), "unclosed bracket is literal");
        assert!(!m("[z-a]", "z"), "empty range never matches");
        assert!(m("[!]", "[!]"), "'[!]' has no closing bracket, so it is literal text");
    }

    #[test]
    fn whole_string_only() {
        assert!(!m("abc", "abcd"));
        assert!(!m("abc", "xabc"));
    }
}
