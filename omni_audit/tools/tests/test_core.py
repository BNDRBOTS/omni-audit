from __future__ import annotations

import hashlib
import json
import os

import pytest

import forensic_core as core
from _audit_common import AuditInputError, ensure_within, read_bytes, read_text


def test_unicode_tokens_and_empty_contract():
    assert core.tokens("café naïve") == ["café", "naïve"]
    assert core.tokens("１２３") == ["123"]
    assert core.tokens("") == []
    with pytest.raises(TypeError):
        core.tokens(None)
    with pytest.raises(TypeError):
        core.stem(None)


def test_content_stem_counts_and_unicode_normalization():
    assert core.content_stems("execute") == ["execut"]
    assert core.content_stems("source-first").count("source-first") == 1
    assert "\u0301" not in core.stem("café")
    assert core.content_stems("café") == [core.stem("café")]


def test_malformed_lexicon_is_rejected_without_replacing_last_good(tmp_path):
    good = tmp_path / "good.json"
    good.write_text('{"x": ["execute"]}', encoding="utf-8")
    loaded = core.load_lexicon(str(good))
    assert loaded == {"x": ["execute"]}
    loaded["x"].append("caller-mutation")
    assert core.LEXICON == {"x": ["execute"]}
    previous = core.LEXICON
    bad = tmp_path / "bad.json"
    bad.write_text('{"x": "not-an-array"}', encoding="utf-8")
    with pytest.raises(AuditInputError):
        core.load_lexicon(str(bad))
    assert core.LEXICON is previous
    with pytest.raises(ValueError):
        core.expand_with_lexicon({"x"}, {"x": "not-an-array"})


def test_empty_stem_atom_remains_a_failed_ledger_row():
    def atom(aid, text, stems):
        return core.Atom(aid, "1", "TITLE", "directive", text, 3, core.WEIGHT_LABELS[3], stems=stems)

    report = core.verify(
        [atom("A001.S1", "execute", ["execut"]), atom("A002.S1", "the and", [])],
        "execute", {}, [("L001", "execute")],
    )
    assert [row["atom_id"] for row in report.atom_rows] == ["A001.S1", "A002.S1"]
    assert [row["atom_id"] for row in report.weak_atoms] == ["A002.S1"]
    assert report.weight_mass_preserved[core.WEIGHT_LABELS[3]] == 0.5
    with pytest.raises(ValueError):
        core.verify([atom("A003.S1", "bad", [""])], "execute", {}, [("L001", "execute")])


def test_verify_rejects_misaligned_section_metadata():
    with pytest.raises(ValueError):
        core.verify([], "text", {}, [("L001", "text")], line_sections=[])
    with pytest.raises(ValueError):
        core.verify([], "text", {}, [("L001", "text")], window=0)


def test_hash_rejects_symlink_and_bound(tmp_path):
    target = tmp_path / "target.txt"
    target.write_bytes(b"abc")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(AuditInputError):
        core.sha256_file(str(link))
    with pytest.raises(AuditInputError):
        core.sha256_file(str(target), max_bytes=2)
    assert core.sha256_file(str(target)) == hashlib.sha256(b"abc").hexdigest()


def test_tokenizer_failures_are_blocked_and_do_not_leak_exception_text():
    class Broken:
        def encode(self, text):
            raise RuntimeError("SECRET-TOKEN-MUST-NOT-APPEAR")

    result = core.token_counts("abc", encoders={"o200k_base": Broken(), "cl100k_base": Broken()})
    assert result["tokenizer_status"] == "INCOMPLETE"
    assert "o200k_base" not in result
    assert "SECRET-TOKEN-MUST-NOT-APPEAR" not in json.dumps(result)


def test_injected_encoder_mapping_does_not_fall_back(monkeypatch):
    called = []

    def fallback(*args, **kwargs):
        called.append(True)
        raise core.TokenizerUnavailable("unexpected fallback")

    monkeypatch.setattr(core, "tokenizer_encoder", fallback)

    class Encoder:
        def encode(self, text):
            return [1]

    result = core.token_counts("abc", encoders={"o200k_base": Encoder()})
    assert not called
    assert result["tokenizer_status"] == "INCOMPLETE"
    assert "cl100k_base" not in result


def test_injected_encoders_measure_without_network(encoders):
    result = core.token_counts("abc", encoders=encoders)
    assert result["o200k_base"] == 3
    assert result["cl100k_base"] == 3
    assert result["tokenizer_status"] == "PASS"
    ratios = core.ratio_block("a", "bb", encoders=encoders)
    assert ratios["o200k_base"] == {
        "source": 1, "compressed": 2, "retained_pct": 200.0, "reduction_pct": -100.0,
    }


def test_bounded_utf8_and_path_containment(tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"\xff")
    with pytest.raises(AuditInputError):
        read_text(str(bad))
    large = tmp_path / "large.txt"
    large.write_bytes(b"x" * 20)
    with pytest.raises(AuditInputError):
        read_bytes(str(large), max_bytes=4)
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(AuditInputError):
        ensure_within(tmp_path / "escape.txt", root)
    assert ensure_within(root / "ok.txt", root) == str(root / "ok.txt")


def test_verify_is_pure_and_rejects_identifier_collisions():
    atom = core.Atom("A001.S1", "1", "TITLE", "directive", "execute", 3, core.WEIGHT_LABELS[3], stems=["execut"])
    original = (atom.anchors[:], atom.coverage)
    first = core.verify([atom], "execute", {}, [("L001", "execute")])
    second = core.verify([atom], "execute", {}, [("L001", "execute")])
    assert first.atom_rows == second.atom_rows
    assert (atom.anchors, atom.coverage) == original
    duplicate = core.Atom("A001.S1", "1", "TITLE", "directive", "execute", 3, core.WEIGHT_LABELS[3], stems=["execut"])
    with pytest.raises(ValueError):
        core.verify([atom, duplicate], "execute", {}, [("L001", "execute")])
    with pytest.raises(ValueError):
        core.verify([atom], "execute", {}, [("L001", "a"), ("L001", "b")])


def test_json_rejects_duplicate_keys_nonfinite_and_nul_paths(tmp_path):
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"x": 1, "x": 2}', encoding="utf-8")
    with pytest.raises(AuditInputError):
        core.load_json(str(duplicate))
    nonfinite = tmp_path / "nonfinite.json"
    nonfinite.write_text('{"x": NaN}', encoding="utf-8")
    with pytest.raises(AuditInputError):
        core.load_json(str(nonfinite))
    with pytest.raises(AuditInputError):
        read_bytes("bad\0path")


def test_evidence_serializers_redact_credentials(capsys):
    import build_release as release
    import verify_isomorphism as verifier

    secret = "api_key=super-secret-value"
    ledger = release._ledger_text([{"source_directive": secret}])
    assert secret not in ledger
    assert "[REDACTED]" in ledger
    verifier._print_summary({"OVERALL": "FAIL", "uncovered": [secret]})
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert "[REDACTED]" in captured.out


def test_atomic_write_preserves_mode_and_rejects_symlink_root(tmp_path):
    from _audit_common import write_text_atomic

    root = tmp_path / "root"
    root.mkdir()
    destination = root / "out.txt"
    destination.write_text("old", encoding="utf-8")
    destination.chmod(0o640)
    write_text_atomic(destination, "new", root=root)
    assert destination.read_text(encoding="utf-8") == "new"
    assert destination.stat().st_mode & 0o777 == 0o640
    outside = tmp_path / "outside"
    outside.mkdir()
    link = root / "link"
    link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(AuditInputError):
        write_text_atomic(link / "escape.txt", "bad", root=root)
    assert not (outside / "escape.txt").exists()
    with pytest.raises(AuditInputError):
        write_text_atomic(link / "escape.txt", "bad")
    assert not (outside / "escape.txt").exists()


def test_atomic_outputs_enforce_size_bound(tmp_path, monkeypatch):
    import _audit_common as common

    monkeypatch.setattr(common, "MAX_FILE_BYTES", 4)
    destination = tmp_path / "out.txt"
    with pytest.raises(AuditInputError):
        common.write_bytes_atomic(destination, b"12345")
    with pytest.raises(AuditInputError):
        common.write_files_atomic({destination: b"12345"})
    assert not destination.exists()


def test_manifest_rejects_control_character_paths(tmp_path, monkeypatch):
    import build_release as release

    home = tmp_path
    root = home / "omni_audit"
    evidence = root / "evidence"
    evidence.mkdir(parents=True)
    (root / "bad\nname.txt").write_text("x", encoding="utf-8")
    deliver = home / "deliver.md"
    deliver.write_text("x", encoding="utf-8")
    monkeypatch.setattr(release, "ROOT", str(root))
    monkeypatch.setattr(release, "HOME", str(home))
    monkeypatch.setattr(release, "E", str(evidence))
    with pytest.raises(AuditInputError):
        release._manifest_entries(str(deliver))


def test_atomic_group_rejects_hardlink_aliases(tmp_path):
    from _audit_common import write_files_atomic

    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("original", encoding="utf-8")
    os.link(first, second)
    with pytest.raises(AuditInputError):
        write_files_atomic({first: b"new-first", second: b"new-second"})
    assert first.read_text(encoding="utf-8") == "original"
    assert second.read_text(encoding="utf-8") == "original"


def test_atomic_writes_reject_existing_hardlinks(tmp_path):
    from _audit_common import write_bytes_atomic, write_files_atomic

    protected = tmp_path / "protected.txt"
    protected.write_text("original", encoding="utf-8")
    alias = tmp_path / "alias.txt"
    os.link(protected, alias)
    with pytest.raises(AuditInputError):
        write_bytes_atomic(alias, b"replacement")
    with pytest.raises(AuditInputError):
        write_files_atomic({alias: b"replacement"})
    assert protected.read_text(encoding="utf-8") == "original"
    assert alias.read_text(encoding="utf-8") == "original"
    assert alias.stat().st_nlink == 2


def test_atomic_group_rolls_back_earlier_outputs(tmp_path, monkeypatch):
    import _audit_common as common

    root = tmp_path / "root"
    root.mkdir()
    first = root / "first.txt"
    second = root / "second.txt"
    first.write_text("old-first", encoding="utf-8")
    second.write_text("old-second", encoding="utf-8")
    original = common.write_bytes_atomic
    calls = 0

    def fail_second(path, data, *, root=None):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise AuditInputError("injected second-write failure")
        return original(path, data, root=root)

    monkeypatch.setattr(common, "write_bytes_atomic", fail_second)
    with pytest.raises(AuditInputError):
        common.write_files_atomic({first: b"new-first", second: b"new-second"}, root=root)
    assert first.read_text(encoding="utf-8") == "old-first"
    assert second.read_text(encoding="utf-8") == "old-second"


def test_atomic_group_rolls_back_on_keyboard_interrupt(tmp_path, monkeypatch):
    import _audit_common as common

    root = tmp_path / "root"
    root.mkdir()
    first = root / "first.txt"
    second = root / "second.txt"
    first.write_text("old-first", encoding="utf-8")
    second.write_text("old-second", encoding="utf-8")
    original = common.write_bytes_atomic
    calls = 0

    def interrupt_second(path, data, *, root=None):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt()
        return original(path, data, root=root)

    monkeypatch.setattr(common, "write_bytes_atomic", interrupt_second)
    with pytest.raises(KeyboardInterrupt):
        common.write_files_atomic({first: b"new-first", second: b"new-second"}, root=root)
    assert first.read_text(encoding="utf-8") == "old-first"
    assert second.read_text(encoding="utf-8") == "old-second"
