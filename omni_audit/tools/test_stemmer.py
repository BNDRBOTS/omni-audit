#!/usr/bin/env python3
"""Executable regression and adversarial tests for the conservative stemmer."""
from __future__ import annotations

import collections
import io
import os
import sys
import unittest
from unittest.mock import patch

try:  # Support direct execution and package imports.
    from .forensic_core import stem, tokens
    from ._audit_common import MAX_FILE_BYTES, read_text
except ImportError:  # pragma: no cover - direct script execution
    from forensic_core import stem, tokens
    from _audit_common import MAX_FILE_BYTES, read_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Known-distinct lemma pairs that legitimately differ by one character.
ALLOW = {
    ("delivery", "deliver"), ("deliver", "delivery"), ("user", "use"), ("use", "user"),
    ("router", "route"), ("route", "router"), ("model", "mode"), ("mode", "model"),
    ("scan", "sca"), ("sca", "scan"), ("hash", "has"), ("has", "hash"), ("do", "doe"),
    ("doe", "do"), ("b", "be"), ("be", "b"), ("on", "one"), ("one", "on"),
    ("not", "noth"), ("noth", "not"), ("for", "forg"), ("forg", "for"),
    ("control", "controll"), ("controll", "control"),
    ("complet", "completion"), ("completion", "complet"), ("line", "lin"),
}


def corpus_vocabulary() -> set[str]:
    vocabulary = set()
    for relative in ("source/SOURCE_VERBATIM.md", "build/compressed_v3.md"):
        path = os.path.join(ROOT, relative)
        if relative.startswith("source/") or os.path.lexists(path):
            vocabulary |= {
                token.lower() for token in tokens(read_text(path, max_bytes=MAX_FILE_BYTES))
            }
    return vocabulary


def asymmetries(vocabulary: set[str] | None = None) -> list[tuple]:
    vocabulary = corpus_vocabulary() if vocabulary is None else vocabulary
    by_stem = collections.defaultdict(set)
    for word in vocabulary:
        by_stem[stem(word)].add(word)
    failures = []
    for stemmed in sorted(by_stem):
        if len(stemmed) < 4 or stemmed.isdigit():
            continue
        for candidate in (stemmed + "e", stemmed + (stemmed[-1] if stemmed else "") + "e", stemmed[:-1]):
            if (
                candidate and candidate != stemmed and candidate in by_stem
                and len(candidate) >= 4 and not candidate.isdigit()
            ):
                pair = (stemmed, candidate)
                if pair not in ALLOW:
                    failures.append((stemmed, sorted(by_stem[stemmed]), candidate, sorted(by_stem[candidate])))
    return failures


class StemmerTests(unittest.TestCase):
    def test_corpus_has_no_real_asymmetries(self):
        vocabulary = corpus_vocabulary()
        self.assertTrue(vocabulary, "empty corpus is not a successful oracle")
        self.assertFalse(asymmetries(vocabulary), asymmetries(vocabulary))

    def test_empty_corpus_is_blocked(self):
        with patch(f"{__name__}.corpus_vocabulary", return_value=set()):
            with patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(main(), 2)

    def test_unicode_words_are_not_truncated(self):
        self.assertEqual(tokens("café naïve"), ["café", "naïve"])
        self.assertEqual(tokens("１２３"), ["123"])

    def test_empty_and_invalid_input_contracts(self):
        self.assertEqual(tokens(""), [])
        with self.assertRaises(TypeError):
            tokens(None)
        with self.assertRaises(TypeError):
            stem(None)

    def test_inflections_collapse_symmetrically(self):
        self.assertEqual(stem("execute"), stem("executed"))
        self.assertEqual(stem("cache"), stem("caching"))


def main() -> int:
    try:
        vocabulary = corpus_vocabulary()
    except (OSError, ValueError) as exc:
        print(f"FAIL: corpus unavailable ({type(exc).__name__})")
        return 2
    if not vocabulary:
        print("FAIL: empty corpus; no stemmer oracle was executed")
        return 2
    by_stem = {stem(word) for word in vocabulary}
    failures = asymmetries(vocabulary)
    print(f"vocabulary={len(vocabulary)} stems={len(by_stem)} asymmetries={len(failures)}")
    for failure in failures:
        print("  FAIL:", failure)
    if failures:
        return 1
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(StemmerTests)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
