from __future__ import annotations

import os
from pathlib import Path

import pytest

import optimize as optimizer
import verify_isomorphism as verifier
from _audit_common import AuditInputError


CANONICAL = Path(__file__).resolve().parents[3] / "OMNI-AUDIT_COMPRESSED.md"


def test_optimizer_regression_and_idempotency(tmp_path, encoders):
    first = tmp_path / "first.md"
    second = tmp_path / "second.md"
    first_log = tmp_path / "first.json"
    second_log = tmp_path / "second.json"
    assert optimizer.optimize(str(CANONICAL), str(first), encoders=encoders, log_path=str(first_log))
    assert optimizer.optimize(str(CANONICAL), str(second), encoders=encoders, log_path=str(second_log))
    assert first.read_bytes() == second.read_bytes()
    assert first_log.read_bytes() == second_log.read_bytes()
    verdict, _ = verifier.evaluate(str(first), encoders=encoders)
    assert verdict["OVERALL"] == "PASS"


def test_optimizer_rejects_in_place_and_invalid_bounds(tmp_path, encoders):
    source = tmp_path / "source.md"
    source.write_text(CANONICAL.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(AuditInputError):
        optimizer.optimize(str(source), str(source), encoders=encoders)
    with pytest.raises(ValueError):
        optimizer.optimize(str(source), str(tmp_path / "out.md"), max_passes=-1, encoders=encoders)
    with pytest.raises(ValueError):
        optimizer.optimize(str(source), str(tmp_path / "out.md"), max_passes=True, encoders=encoders)


def test_protected_section_header_has_no_index_error():
    assert optimizer.protected("y", "§1")
    assert optimizer.protected("y", "§14")
    with pytest.raises(TypeError):
        optimizer.protected(None, "§1")


def _checker():
    text = CANONICAL.read_text(encoding="utf-8")
    doc = optimizer.Doc(text)
    rendered = [("".join(tokens)).strip() for tokens in doc.lines]
    n_global = next(i for i, line in enumerate(rendered) if line.startswith("§1 "))
    lexicon = optimizer.load_json(os.path.join(optimizer.ROOT, "tools", "lexicon.json"))
    lexicon = {key: value for key, value in lexicon.items() if not key.startswith("_")}
    checker = optimizer.Checker(
        os.path.join(optimizer.ROOT, "source", "SOURCE_VERBATIM.md"), lexicon, doc, n_global
    )
    return doc, checker


def _rollback_checker():
    """Provide a stable deletion target even after the canonical text is optimized."""
    doc = optimizer.Doc("§1 x\nfoo bar the\n")
    checker = optimizer.Checker(
        os.path.join(optimizer.ROOT, "source", "SOURCE_VERBATIM.md"), {}, doc, 1
    )
    checker.required = set()
    checker.atom_ok = lambda k: True
    selected = next((i, j) for i, j, token in doc.word_positions() if token == "the")
    return doc, checker, selected


def test_checker_enforces_verbatim_literals_and_source_numerals():
    original = CANONICAL.read_text(encoding="utf-8")
    for forged in (
        original.replace("PASS", "PASSWORD"),
        original.replace("parser/AST/IR reuse", "parser/AST reuse"),
        original.replace("28-finding", "29-finding"),
    ):
        doc, checker = _checker()
        checker.doc = optimizer.Doc(forged)
        assert not checker.literals_ok()


def test_empty_source_or_empty_stem_atom_is_not_optimizer_valid(tmp_path):
    empty_source = tmp_path / "empty-source.md"
    empty_source.write_text("", encoding="utf-8")
    empty_checker = optimizer.Checker(str(empty_source), {}, optimizer.Doc("§1 x\n"), 1)
    assert not empty_checker.all_atoms_ok()

    stopword_source = tmp_path / "stopword-source.md"
    stopword_source.write_text("1. TEST\nthe and\n", encoding="utf-8")
    checker = optimizer.Checker(str(stopword_source), {}, optimizer.Doc("§1 x\n"), 1)
    assert any(not stems for stems in checker.atom_stems)
    assert not checker.all_atoms_ok()


def test_delete_that_creates_a_stem_updates_global_counts():
    doc = optimizer.Doc("§1 x\nfoo bar\n")
    lexicon = optimizer.load_json(os.path.join(optimizer.ROOT, "tools", "lexicon.json"))
    lexicon = {key: value for key, value in lexicon.items() if not key.startswith("_")}
    checker = optimizer.Checker(
        os.path.join(optimizer.ROOT, "source", "SOURCE_VERBATIM.md"), lexicon, doc, 1
    )
    # Isolate the counter invariant from the document-specific constraints.
    checker.required = set()
    checker.atom_ok = lambda k: True
    checker.literals_ok = lambda: True
    assert checker.try_delete(1, 1)
    assert checker.lstems_all[1] == {"foobar"}
    assert checker.doc_count["foobar"] == 1


def test_tab_section_anchor_is_accepted_by_optimizer(tmp_path, encoders):
    source = tmp_path / "tab-source.md"
    source.write_text(
        CANONICAL.read_text(encoding="utf-8").replace("§1 ", "§1\t", 1),
        encoding="utf-8",
    )
    output = tmp_path / "tab-output.md"
    log = tmp_path / "tab-log.json"
    assert optimizer.optimize(
        str(source), str(output), max_passes=0, encoders=encoders, log_path=str(log)
    )
    assert output.is_file() and log.is_file()


def test_interrupted_delete_restores_exact_state(tmp_path, monkeypatch):
    doc, checker, selected = _rollback_checker()
    before = checker._snapshot()
    before_render = doc.render()

    def interrupt(i, j):
        doc.lines[i][j] = ""
        raise KeyboardInterrupt()

    monkeypatch.setattr(checker, "_try_delete_unchecked", interrupt)
    with pytest.raises(KeyboardInterrupt):
        checker.try_delete(*selected)
    assert doc.render() == before_render
    assert checker._snapshot()[2] == before[2]


def test_failed_constraint_check_rolls_back_exact_state():
    doc, checker, selected = _rollback_checker()
    before = checker._snapshot()
    before_render = doc.render()

    def broken_literals():
        raise RuntimeError("injected constraint failure")

    checker.literals_ok = broken_literals
    with pytest.raises(RuntimeError):
        checker.try_delete(*selected)
    assert doc.render() == before_render
    assert checker._snapshot()[2] == before[2]


def test_log_cannot_alias_document_output(tmp_path, encoders):
    output = tmp_path / "same-output.md"
    with pytest.raises(AuditInputError):
        optimizer.optimize(
            str(CANONICAL), str(output), max_passes=0, encoders=encoders, log_path=str(output)
        )
    assert not output.exists()


def test_optimizer_refuses_source_and_log_aliases(clean_repo, monkeypatch, encoders):
    monkeypatch.setattr(optimizer, "ROOT", str(clean_repo / "omni_audit"))
    monkeypatch.setattr(optimizer, "HOME", str(clean_repo))
    source = clean_repo / "omni_audit" / "source" / "SOURCE_VERBATIM.md"
    canonical = clean_repo / "OMNI-AUDIT_COMPRESSED.md"
    before = source.read_bytes()
    output = clean_repo / "omni_audit" / "build" / "optimizer-output.md"
    log = clean_repo / "omni_audit" / "build" / "optimizer-log.json"

    with pytest.raises(AuditInputError):
        optimizer.optimize(
            str(canonical), str(source), max_passes=0, encoders=encoders, log_path=str(log)
        )
    assert source.read_bytes() == before
    assert not output.exists() and not log.exists()

    with pytest.raises(AuditInputError):
        optimizer.optimize(
            str(canonical), str(output), max_passes=0, encoders=encoders, log_path=str(source)
        )
    assert source.read_bytes() == before
    assert not output.exists() and not log.exists()
