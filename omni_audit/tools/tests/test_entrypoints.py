from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


def _run(script: Path, repo: Path, env, *args):
    return subprocess.run(
        [sys.executable, str(script), *map(str, args)],
        cwd=repo, env=env, capture_output=True, text=True,
    )


def _tree_hashes(root: Path):
    result = {}
    for path in root.rglob("*"):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        result[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def test_all_operator_modules_import_without_side_effects(clean_repo, script_env):
    tools = clean_repo / "omni_audit" / "tools"
    result = subprocess.run(
        [sys.executable, "-c", "import build_release, forensic_core, make_report, optimize, verify_isomorphism"],
        cwd=tools, env={**script_env, "PYTHONPATH": str(tools)}, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr


def test_release_rejects_invalid_input_without_publishing(clean_repo, script_env):
    build = clean_repo / "omni_audit" / "build"
    build.mkdir()
    (build / "compressed_v10.md").write_text("", encoding="utf-8")
    watched = [
        clean_repo / "OMNI-AUDIT_COMPRESSED.md",
        clean_repo / "omni_audit" / "evidence" / "verdict_final.json",
        clean_repo / "omni_audit" / "evidence" / "MANIFEST.sha256",
        clean_repo / "omni_audit" / "evidence" / "VERIFICATION_REPORT.md",
    ]
    before = {path: path.read_bytes() for path in watched}
    result = _run(clean_repo / "omni_audit" / "tools" / "build_release.py", clean_repo, script_env)
    assert result.returncode != 0
    assert json.loads(result.stdout)["OVERALL"] == "FAIL"
    assert all(path.read_bytes() == content for path, content in before.items())


def test_release_refuses_source_and_existing_output_aliases(clean_repo, script_env):
    build = clean_repo / "omni_audit" / "build"
    build.mkdir()
    canonical = clean_repo / "OMNI-AUDIT_COMPRESSED.md"
    (build / "compressed_v10.md").write_bytes(canonical.read_bytes())
    script = clean_repo / "omni_audit" / "tools" / "build_release.py"
    for target in (clean_repo / "omni_audit" / "source" / "SOURCE_VERBATIM.md", clean_repo / "README.md"):
        before = target.read_bytes()
        result = _run(script, clean_repo, script_env, "--output", str(target))
        assert result.returncode == 2
        assert json.loads(result.stdout)["OVERALL"] == "BLOCKED"
        assert target.read_bytes() == before


def test_release_refuses_input_and_hardlink_output_aliases(clean_repo, script_env):
    build = clean_repo / "omni_audit" / "build"
    build.mkdir()
    canonical = clean_repo / "OMNI-AUDIT_COMPRESSED.md"
    (build / "compressed_v10.md").write_bytes(canonical.read_bytes())
    script = clean_repo / "omni_audit" / "tools" / "build_release.py"
    evidence = clean_repo / "omni_audit" / "evidence"

    # The input itself is also a fixed release output.  It must survive.
    input_path = evidence / "verdict_final.json"
    input_path.write_bytes(canonical.read_bytes())
    before = input_path.read_bytes()
    result = _run(script, clean_repo, script_env, "--compressed", input_path)
    assert result.returncode == 2
    assert json.loads(result.stdout)["OVERALL"] == "BLOCKED"
    assert input_path.read_bytes() == before

    # A hard link to the source is not a safe evidence destination either.
    source = clean_repo / "omni_audit" / "source" / "SOURCE_VERBATIM.md"
    source_before = source.read_bytes()
    input_path.unlink()
    os.link(source, input_path)
    result = _run(script, clean_repo, script_env)
    assert result.returncode == 2
    assert json.loads(result.stdout)["OVERALL"] == "BLOCKED"
    assert source.read_bytes() == source_before


def test_release_manifest_is_verifiable_and_idempotent(clean_repo, script_env):
    build = clean_repo / "omni_audit" / "build"
    build.mkdir()
    canonical = clean_repo / "OMNI-AUDIT_COMPRESSED.md"
    (build / "compressed_v10.md").write_bytes(canonical.read_bytes())
    script = clean_repo / "omni_audit" / "tools" / "build_release.py"
    first = _run(script, clean_repo, script_env)
    assert first.returncode == 0, first.stderr + first.stdout
    verdict = json.loads(first.stdout)
    assert verdict["OVERALL"] == "PASS"
    assert verdict["report_status"] == "PASS"
    manifest = clean_repo / "omni_audit" / "evidence" / "MANIFEST.sha256"
    entries = manifest.read_text(encoding="utf-8").splitlines()
    assert entries
    assert any(entry.endswith("  README.md") for entry in entries)
    assert not any("MANIFEST.sha256" in entry for entry in entries)
    for entry in entries:
        expected, relative = entry.split("  ", 1)
        artifact = clean_repo / relative
        assert artifact.is_file(), relative
        assert hashlib.sha256(artifact.read_bytes()).hexdigest() == expected, relative
    with (clean_repo / "omni_audit" / "evidence" / "atom_ledger.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        for row in csv.DictReader(handle):
            assert all(value is None or value == value.rstrip() for value in row.values())
    before = _tree_hashes(clean_repo)
    second = _run(script, clean_repo, script_env)
    assert second.returncode == 0, second.stderr + second.stdout
    assert _tree_hashes(clean_repo) == before


def test_ledger_text_uses_lf_line_endings():
    import build_release as release

    text = release._ledger_text([])
    assert "\r" not in text
    assert text.endswith("\n")


def test_release_encoder_failure_is_incomplete(encoders):
    import build_release as release
    import verify_isomorphism as verifier

    root = Path(__file__).resolve().parents[3]
    source_path = root / "omni_audit" / "source" / "SOURCE_VERBATIM.md"
    compressed_path = root / "OMNI-AUDIT_COMPRESSED.md"
    source = source_path.read_text(encoding="utf-8")
    compressed = compressed_path.read_text(encoding="utf-8")
    evaluation, report = verifier.evaluate(str(compressed_path), encoders=encoders)

    class BrokenEncoder:
        def encode(self, text):
            raise RuntimeError("encoder-secret-must-not-leak")

    verdict, _ = release._release_verdict(
        evaluation, report, source, compressed, str(compressed_path), BrokenEncoder(), 0, None
    )
    assert verdict["per_section_tokens"]["status"] == "INCOMPLETE"
    assert verdict["OVERALL"] == "INCOMPLETE"
    assert "encoder-secret-must-not-leak" not in str(verdict)


def test_release_subprocess_timeout_is_blocked(clean_repo, script_env, monkeypatch):
    # Exercise the timeout branch in-process without waiting for a real child.
    import build_release

    monkeypatch.setattr(build_release, "VERIFIER_TIMEOUT_SECONDS", 0.001)
    monkeypatch.setattr(
        build_release.subprocess, "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            build_release.subprocess.TimeoutExpired(args[0], kwargs.get("timeout"))
        ),
    )
    rc, error = build_release._independent_verifier(
        str(clean_repo / "OMNI-AUDIT_COMPRESSED.md"), False
    )
    assert rc is None
    assert error == "TimeoutExpired"
