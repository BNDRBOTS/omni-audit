from __future__ import annotations

import copy
import csv
import json
from pathlib import Path

import pytest

import make_report
from _audit_common import AuditInputError


AUDIT_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = AUDIT_ROOT / "evidence"


def _inputs():
    verdict = json.loads((EVIDENCE / "verdict_final.json").read_text(encoding="utf-8"))
    with (EVIDENCE / "atom_ledger.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    damage = json.loads((EVIDENCE / "ablation_damage_examples.json").read_text(encoding="utf-8"))
    optimizer = json.loads((EVIDENCE / "optimizer_log.json").read_text(encoding="utf-8"))
    return verdict, rows, damage, optimizer


def test_report_escapes_markdown_and_redacts_credentials():
    verdict, rows, damage, optimizer = _inputs()
    rows = copy.deepcopy(rows)
    injected = next(row for row in rows if row["urgency_weight"] in ("4", "5"))
    injected["source_directive"] = "safe | <script>alert(1)</script> `api_key=super-secret`\nnext\x00\x1b"
    injected["compressed_anchor_text"] = "carrier|with`backtick"
    report = make_report.render_report(verdict, rows, damage, optimizer, None)
    assert "super-secret" not in report
    assert "<script>" not in report
    assert "&lt;script&gt;" in report
    assert "carrier\\|with" in report
    assert "&#96;" in report
    assert "\x00" not in report
    assert "\x1b" not in report
    assert "BLOCKED" in report


def test_report_handles_empty_optimizer_passes_and_missing_ablation():
    verdict, rows, damage, _ = _inputs()
    report = make_report.render_report(verdict, rows, damage, {"passes": [], "accepted": []}, None)
    assert "0 accepted" in report
    assert "BLOCKED" in report


def test_report_cannot_turn_incomplete_measurements_into_pass():
    verdict, rows, damage, optimizer = _inputs()
    verdict = copy.deepcopy(verdict)
    verdict["OVERALL"] = "PASS"
    verdict["COMPLETENESS"] = "INCOMPLETE"
    report = make_report.render_report(verdict, rows, damage, optimizer, None)
    assert "**Verdict:** `INCOMPLETE`" in report
    assert "**Verdict:** `PASS`" not in report


def test_ledger_loader_rejects_malformed_or_empty_evidence(tmp_path):
    valid = (EVIDENCE / "atom_ledger.csv").read_text(encoding="utf-8")
    malformed = tmp_path / "malformed.csv"
    malformed.write_text(valid.replace("atom_id,", "atom_id,extra,", 1), encoding="utf-8")
    with pytest.raises(AuditInputError):
        make_report._load_rows(str(malformed))
    empty = tmp_path / "empty.csv"
    empty.write_text(valid.splitlines()[0] + "\n", encoding="utf-8")
    with pytest.raises(AuditInputError):
        make_report._load_rows(str(empty))


def test_report_rejects_incomplete_verdict_schema():
    verdict, rows, damage, optimizer = _inputs()
    verdict = copy.deepcopy(verdict)
    del verdict["metrics"]
    with pytest.raises(AuditInputError):
        make_report.render_report(verdict, rows, damage, optimizer, None)


def test_report_rejects_malformed_schema_and_marks_missing_measurements():
    verdict, rows, damage, optimizer = _inputs()
    malformed = copy.deepcopy(verdict)
    malformed["V3_urgency_tiers"] = []
    with pytest.raises(AuditInputError):
        make_report.render_report(malformed, rows, damage, optimizer, None)
    nonfinite = copy.deepcopy(verdict)
    nonfinite["metrics"]["chars"]["source"] = float("nan")
    with pytest.raises(AuditInputError):
        make_report.render_report(nonfinite, rows, damage, optimizer, None)
    missing = copy.deepcopy(verdict)
    missing["per_section_tokens"]["compressed"].pop("0", None)
    report = make_report.render_report(missing, rows, damage, optimizer, None)
    assert "| §0 | BLOCKED | BLOCKED | — |" in report


def test_report_cannot_overwrite_inputs_or_existing_custom_outputs(clean_repo):
    evidence = clean_repo / "omni_audit" / "evidence"
    for name in ("verdict_final.json", "metrics.json"):
        destination = evidence / name
        before = destination.read_bytes()
        with pytest.raises(AuditInputError):
            make_report.main(str(destination), evidence_dir=str(evidence))
        assert destination.read_bytes() == before


def test_importing_report_module_does_not_require_evidence(clean_repo, script_env):
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-c", "import make_report; print('imported')"],
        cwd=clean_repo / "omni_audit" / "tools",
        env={**script_env, "PYTHONPATH": str(clean_repo / "omni_audit" / "tools")},
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "imported"
