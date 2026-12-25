from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import verify_isomorphism as verifier


CANONICAL = Path(__file__).resolve().parents[3] / "OMNI-AUDIT_COMPRESSED.md"


def test_canonical_document_retains_gate_behavior(encoders):
    verdict, report = verifier.evaluate(str(CANONICAL), encoders=encoders)
    assert verdict["OVERALL"] == "PASS"
    assert verdict["V5_structure"]["status"] == "PASS"
    assert verdict["V6_status"] == "PASS"
    assert report.source_stems == 777


def test_missing_measurements_are_incomplete_not_pass():
    verdict, _ = verifier.evaluate(str(CANONICAL), encoders={})
    assert verdict["V1_stem_coverage"]["status"] == "PASS"
    assert verdict["V6_status"] == "INCOMPLETE"
    assert verdict["COMPLETENESS"] == "INCOMPLETE"
    assert verdict["OVERALL"] == "INCOMPLETE"
    assert verifier.main(str(CANONICAL), emit=False, encoders={}) == 1


def test_literals_are_verbatim_bounded_and_numerals_are_enforced(encoders):
    source_path = CANONICAL.parent / "omni_audit" / "source" / "SOURCE_VERBATIM.md"
    source = source_path.read_text(encoding="utf-8")
    compressed = CANONICAL.read_text(encoding="utf-8")

    verdict, _ = verifier.evaluate(
        "unused", src_text=source, comp_text=compressed.replace("PASS", "PASSWORD"),
        encoders=encoders,
    )
    assert verdict["V4_literals"]["status"] == "FAIL"
    assert "PASS" in verdict["V4_literals"]["missing"]

    verdict, _ = verifier.evaluate(
        "unused", src_text=source,
        comp_text=compressed.replace("parser/AST/IR reuse", "parser/AST reuse"),
        encoders=encoders,
    )
    assert verdict["V4_literals"]["status"] == "FAIL"
    assert "IR" in verdict["V4_literals"]["missing"]

    verdict, _ = verifier.evaluate(
        "unused", src_text=source.replace("28-finding", "29-finding"),
        comp_text=compressed, encoders=encoders,
    )
    assert verdict["V4_literals"]["status"] == "FAIL"
    assert "29" in verdict["V4_literals"]["missing_numerals"]


def test_duplicate_section_is_not_a_pass(tmp_path, encoders):
    path = tmp_path / "duplicate.md"
    path.write_text(CANONICAL.read_text(encoding="utf-8") + "\n§1 forged duplicate\n", encoding="utf-8")
    verdict, _ = verifier.evaluate(str(path), encoders=encoders)
    assert verdict["OVERALL"] == "FAIL"
    assert verdict["V5_structure"]["duplicate_sections"] == [1]
    assert verifier.main(str(path), emit=False, encoders=encoders) == 1


def test_tab_section_anchor_is_recognized(encoders):
    compressed = CANONICAL.read_text(encoding="utf-8").replace("§1 ", "§1\t", 1)
    verdict, _ = verifier.evaluate("unused", comp_text=compressed, encoders=encoders)
    assert verdict["V5_structure"]["status"] == "PASS"
    assert verdict["V2_atom_coverage"]["status"] == "PASS"


def test_incomplete_gate_is_not_a_fail_or_pass(monkeypatch, encoders):
    original = verifier.verify

    def drop_tier(*args, **kwargs):
        report = original(*args, **kwargs)
        report.weight_mass_preserved.pop(next(iter(report.weight_mass_preserved)))
        return report

    monkeypatch.setattr(verifier, "verify", drop_tier)
    verdict, _ = verifier.evaluate(str(CANONICAL), encoders=encoders)
    assert verdict["V3_weight_mass"]["status"] == "INCOMPLETE"
    assert verdict["OVERALL"] == "INCOMPLETE"


def test_source_hash_pin_is_enforced_before_evaluation():
    assert verifier.main(
        str(CANONICAL), emit=False, expected_source_sha256="0" * 64,
    ) == 2


def test_missing_input_is_blocked_without_evidence_write(clean_repo, script_env):
    evidence = clean_repo / "omni_audit" / "evidence"
    before = {path.name for path in evidence.iterdir()}
    command = [
        sys.executable, str(clean_repo / "omni_audit" / "tools" / "verify_isomorphism.py"),
        str(clean_repo / "does-not-exist.md"),
    ]
    result = subprocess.run(command, cwd=clean_repo, env=script_env, capture_output=True, text=True)
    assert result.returncode == 2
    assert json.loads(result.stdout)["OVERALL"] == "BLOCKED"
    assert {path.name for path in evidence.iterdir()} == before


def test_unusual_filename_cannot_inject_evidence_path(clean_repo, script_env, tmp_path):
    source = clean_repo / "OMNI-AUDIT_COMPRESSED.md"
    unusual = clean_repo / "bad\nname.md"
    unusual.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(clean_repo / "omni_audit" / "tools" / "verify_isomorphism.py"), str(unusual)],
        cwd=clean_repo, env=script_env, capture_output=True, text=True,
    )
    assert result.returncode == 0
    evidence = clean_repo / "omni_audit" / "evidence"
    assert not any("\n" in path.name for path in evidence.iterdir())
    assert list(evidence.glob("verdict_bad_name*"))
