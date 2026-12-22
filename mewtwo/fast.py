"""Optional Rust speed-ups (the ``mewtwo_fast`` extension in ``rust/fast``).

Mewtwo works the same without them: every caller keeps its pure-Python code and uses it whenever
the extension isn't installed, can't handle an input, or ``MEWTWO_NO_RUST=1`` is set. The Python
code is also the reference the tests compare the Rust code against.

Install the extension with ``pip install ./rust/fast`` (needs a Rust toolchain).
"""

from __future__ import annotations

import functools
import os
import re
import sys

API_VERSION = 1

# Python's re treats these as matching 'i' under IGNORECASE; the regex crate does not
# (Unicode case folding has no simple mapping for them). Texts that contain them use Python.
_CASE_ODD = ("\u0130", "\u0131")


def load():
    """The ``mewtwo_fast`` module, or None to use the Python code."""
    if os.environ.get("MEWTWO_NO_RUST", "").strip() not in ("", "0"):
        return None
    try:
        import mewtwo_fast
    except ImportError:
        return None
    if getattr(mewtwo_fast, "API_VERSION", None) != API_VERSION:
        return None
    return mewtwo_fast


def available() -> bool:
    return load() is not None


@functools.lru_cache(maxsize=None)
def _class_body(escape: str) -> str:
    """Python's own meaning of ``\\s`` or ``\\d`` (on this Python version), as an explicit
    character class body for the regex crate, whose ``\\s`` and ``\\d`` differ slightly."""
    every = "".join(chr(c) for c in range(sys.maxunicode + 1) if not 0xD800 <= c <= 0xDFFF)
    chars = sorted(set(re.findall("\\" + escape, every)))
    parts, start, prev = [], None, None
    for ch in chars:
        cp = ord(ch)
        if start is None:
            start = prev = cp
        elif cp == prev + 1:
            prev = cp
        else:
            parts.append((start, prev))
            start = prev = cp
    if start is not None:
        parts.append((start, prev))
    return "".join(f"\\x{{{a:X}}}" if a == b else f"\\x{{{a:X}}}-\\x{{{b:X}}}" for a, b in parts)


def rust_pattern(pattern: str, flags: int = 0) -> str:
    """Rewrite a Python regex for the regex crate, or raise ValueError if it uses something that
    could behave differently there. Only the small subset Mewtwo's scanners use is accepted."""
    if flags & ~(re.IGNORECASE | re.DOTALL):
        raise ValueError("only re.I and re.S are supported")
    out: list[str] = []
    i, n, in_class, class_start = 0, len(pattern), False, -1
    while i < n:
        c = pattern[i]
        if c == "\\":
            if i + 1 >= n:
                raise ValueError("trailing backslash")
            nxt = pattern[i + 1]
            if nxt in "sd":
                body = _class_body(nxt)
                out.append(body if in_class else f"[{body}]")
            elif nxt.isalnum() and nxt not in "nrtf":
                # \w, \b, \Z, \1 ... mean something else (or nothing) in the regex crate.
                raise ValueError(f"\\{nxt} is not supported")
            else:
                out.append(pattern[i : i + 2])
            i += 2
            continue
        if in_class:
            if c == "]" and i > class_start:
                in_class = False
            elif c == "[":
                raise ValueError("'[' inside a set reads differently in the regex crate")
            elif c in "&~-" and i + 1 < n and pattern[i + 1] == c:
                raise ValueError("doubled set operator")
        elif c == "[":
            in_class = True
            class_start = i + 1
            if pattern[i + 1 : i + 2] == "^":
                class_start += 1
            if pattern[class_start : class_start + 1] == "]":
                raise ValueError("a ']' first in a set is not supported")
        elif c == "(" and pattern[i + 1 : i + 2] == "?" and pattern[i + 2 : i + 3] != ":":
            raise ValueError("only (?:...) groups are supported")
        out.append(c)
        i += 1
    if in_class:
        raise ValueError("unterminated set")
    prefix = ("i" if flags & re.IGNORECASE else "") + ("s" if flags & re.DOTALL else "")
    return (f"(?{prefix})" if prefix else "") + "".join(out)


class Bank:
    """A list of Python regexes (pattern, flags) that can run in Rust.

    ``scan(text)`` returns, for each pattern, the values Python's ``finditer`` would give
    (group 1 if the pattern has one, else the whole match), or None when the Python code must
    run instead (no extension, a pattern it can't take, or a text it can't treat the same)."""

    def __init__(self, patterns: list[tuple[str, int]]):
        self.patterns = patterns
        self._bank = None
        self._failed = False
        self._fold = any(f & re.IGNORECASE for _, f in patterns)

    def _get(self):
        mod = load()
        if mod is None or self._failed:
            return None
        if self._bank is None:
            try:
                self._bank = mod.RegexBank([rust_pattern(p, f) for p, f in self.patterns])
            except ValueError:
                self._failed = True
                return None
        return self._bank

    def usable_for(self, text: str):
        bank = self._get()
        if bank is None:
            return None
        if self._fold and any(ch in text for ch in _CASE_ODD):
            return None
        return bank

    def scan(self, text: str) -> list[list[str]] | None:
        bank = self.usable_for(text)
        if bank is None:
            return None
        try:
            return bank.scan(text)
        except (UnicodeEncodeError, ValueError):   # lone surrogates can't cross into Rust
            return None

    def captures(self, text: str, index: int) -> list[list[str | None]] | None:
        bank = self.usable_for(text)
        if bank is None:
            return None
        try:
            return bank.captures(text, index)
        except (UnicodeEncodeError, ValueError):
            return None
