#!/usr/bin/env python3
"""Build the deterministic release and its machine-readable evidence.

Default input is ``omni_audit/build/compressed_v10.md`` when present, with the
tracked canonical deliverable as an explicit fallback for a clean upload.  No
output is published when verification fails, is blocked, or is incomplete.
All writes are UTF-8 and atomic.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys

try:  # Support direct execution and package imports.
    from .forensic_core import WEIGHT_LABELS, sha256_file, sha256_text
    from .verify_isomorphism import evaluate as evaluate_compression
    from ._audit_common import (
        AuditInputError, MAX_FILE_BYTES, TokenizerUnavailable, ensure_within, json_bytes, load_json,
        paths_refer_to_same_file, read_text, redact_structure, tokenizer_encoder, write_files_atomic,
    )
except ImportError:  # pragma: no cover - direct script execution
    from forensic_core import WEIGHT_LABELS, sha256_file, sha256_text
    from verify_isomorphism import evaluate as evaluate_compression
    from _audit_common import (
        AuditInputError, MAX_FILE_BYTES, TokenizerUnavailable, ensure_within, json_bytes, load_json,
        paths_refer_to_same_file, read_text, redact_structure, tokenizer_encoder, write_files_atomic,
    )

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = os.path.dirname(ROOT)
E = os.path.join(ROOT, "evidence")
FINAL_SRC = os.path.join(ROOT, "build", "compressed_v10.md")
DELIVER = os.path.join(HOME, "OMNI-AUDIT_COMPRESSED.md")
VERIFIER_TIMEOUT_SECONDS = 120
LEDGER_FIELDS = [
    "atom_id", "source_section", "kind", "urgency_weight", "urgency_label",
    "anchor_lines", "anchor_mode", "coverage", "local_core", "unmatched_stems",
    "source_directive", "compressed_anchor_text",
]


def line_index(text: str):
    if not isinstance(text, str):
        raise TypeError("text must be str")
    out, n = [], 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        n += 1
        out.append((f"L{n:03d}", raw.strip()))
    return out


def sections_of(lines):
    secs, cur = [], "0"
    for lid, text in lines:
        match = re.match(r"^§(\d+)\b", text)
        if match:
            cur = match.group(1)
        secs.append(cur)
    return secs


def per_section_tokens(text: str, pattern: str, encoder=None) -> dict:
    """Measure sections only when a real encoder was supplied/loaded."""
    if encoder is None:
        return {}
    out: dict[str, int] = {}
    cur = "0"
    try:
        for line in text.splitlines():
            match = re.match(pattern, line.strip())
            if match:
                cur = match.group(1)
            out[cur] = out.get(cur, 0) + len(encoder.encode(line + "\n"))
    except Exception as exc:  # noqa: BLE001 - third-party encoder failures are data
        raise TokenizerUnavailable(f"encoder failed ({type(exc).__name__})") from None
    return out


def _load_encoder(encoders, allow_network: bool):
    if encoders is not None:
        return encoders.get("o200k_base")
    try:
        return tokenizer_encoder("o200k_base", allow_network=allow_network)
    except TokenizerUnavailable:
        return None


def _independent_verifier(
    comp_path: str, allow_network: bool, expected_sha256: str | None = None,
    expected_source_sha256: str | None = None,
):
    command = [
        sys.executable, os.path.join(ROOT, "tools", "verify_isomorphism.py"),
        "--no-emit",
    ]
    if allow_network:
        command.append("--allow-tiktoken-network")
    if expected_sha256 is not None:
        command.extend(["--expected-sha256", expected_sha256])
    if expected_source_sha256 is not None:
        command.extend(["--expected-source-sha256", expected_source_sha256])
    command.extend(["--", os.path.abspath(comp_path)])
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONHASHSEED"] = "0"
    env.pop("PYTHONINSPECT", None)
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=ROOT, env=env, timeout=VERIFIER_TIMEOUT_SECONDS, check=False,
        )
        return completed.returncode, None
    except subprocess.TimeoutExpired:
        return None, "TimeoutExpired"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, type(exc).__name__


def _ledger_text(rows: list[dict]) -> str:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output, fieldnames=LEDGER_FIELDS, extrasaction="ignore", lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(redact_structure(rows))
    return output.getvalue()


def _manifest_relative(path: str) -> str:
    relative = os.path.relpath(path, HOME).replace(os.sep, "/")
    if (
        not relative or relative.startswith("/")
        or any(part in ("", ".", "..") for part in relative.split("/"))
        or any(ord(char) < 32 or ord(char) == 127 for char in relative)
    ):
        raise AuditInputError("manifest path is unsafe or contains control characters")
    return relative


def _manifest_entries(deliver_path: str, overrides: dict | None = None) -> list[str]:
    """Hash release files, using prospective bytes for a transactional publish."""
    overrides = {
        os.path.abspath(os.fspath(path)): data for path, data in (overrides or {}).items()
    }
    entries = []
    if os.path.islink(ROOT) or os.path.islink(HOME):
        raise AuditInputError("release root must not be a symlink")
    manifest_path = os.path.abspath(os.path.join(E, "MANIFEST.sha256"))
    excluded_dirs = {
        ".git", ".arena", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    }
    for base, dirs, files in os.walk(HOME, topdown=True, followlinks=False):
        for name in dirs:
            if os.path.islink(os.path.join(base, name)):
                raise AuditInputError("manifest cannot traverse a symlink directory")
        dirs[:] = sorted(name for name in dirs if name not in excluded_dirs)
        for name in sorted(files):
            path = os.path.abspath(os.path.join(base, name))
            if path == manifest_path or name.startswith(".audit-") or name.endswith((".pyc", ".pyo")):
                continue
            if os.path.islink(path):
                raise AuditInputError("manifest cannot include a symlink")
            if not os.path.isfile(path):
                raise AuditInputError("manifest input is not a regular file")
            entries.append((_manifest_relative(path), path))
    deliver_path = os.path.abspath(deliver_path)
    if deliver_path != manifest_path and not any(path == deliver_path for _, path in entries):
        if deliver_path not in overrides and (os.path.islink(deliver_path) or not os.path.isfile(deliver_path)):
            raise AuditInputError("deliverable is not a regular file")
        entries.append((_manifest_relative(deliver_path), deliver_path))
    # Include newly created outputs that are not present during os.walk.
    for path in overrides:
        if path == manifest_path:
            continue
        try:
            inside_root = os.path.commonpath((path, os.path.abspath(HOME))) == os.path.abspath(HOME)
        except ValueError:
            inside_root = False
        if inside_root and not any(existing == path for _, existing in entries):
            if os.path.islink(path):
                raise AuditInputError("manifest cannot include a symlink")
            entries.append((_manifest_relative(path), path))
    lines = []
    for relative, path in sorted(entries, key=lambda item: item[0]):
        if path in overrides:
            digest = hashlib.sha256(overrides[path]).hexdigest()
        else:
            digest = sha256_file(path, max_bytes=MAX_FILE_BYTES)
        lines.append(f"{digest}  {relative}")
    return lines


def _release_verdict(evaluation: dict, rep, src: str, comp: str,
                     deliver_path: str, encoder, verifier_rc,
                     verifier_error: str | None) -> tuple[dict, list[dict]]:
    lines = line_index(comp)
    lut = {lid: text for lid, text in lines}
    rows = []
    for row in rep.atom_rows:
        span = row["anchors"]
        anchor_text = " / ".join(lut.get(item, "") for item in dict.fromkeys(span)) if span else "(global preamble)"
        rows.append({
            "atom_id": row["atom_id"], "source_section": row["section"], "kind": row["kind"],
            "urgency_weight": row["weight"], "urgency_label": row["weight_label"],
            "anchor_lines": "-".join(span) if span else "GLOBAL",
            "anchor_mode": "HOISTED-TO-GLOBAL" if row["hoisted"] and row["local_core"] == 0 else "SECTION-LOCAL",
            "coverage": row["coverage"], "local_core": row["local_core"],
            "unmatched_stems": ";".join(row["missing_global"]),
            "source_directive": row["text"],
            "compressed_anchor_text": anchor_text[:400].rstrip(),
        })

    tiers = {}
    weak_row_ids = {id(row) for row in rep.weak_atoms}
    for weight in range(1, 6):
        tier = [row for row in rep.atom_rows if row["weight"] == weight]
        if tier:
            tiers[WEIGHT_LABELS[weight]] = {
                "atoms": len(tier),
                "fully_preserved": sum(1 for row in tier if id(row) not in weak_row_ids),
                "mean_anchor_coverage": round(sum(row["coverage"] for row in tier) / len(tier), 4),
            }
    metrics = evaluation["V6_metrics"]
    if encoder is None:
        per_section = {"source": {}, "compressed": {}, "status": "INCOMPLETE"}
    else:
        try:
            per_section = {
                "source": per_section_tokens(src, r"^(\d{1,2})\.\s+[A-Z][A-Z]", encoder),
                "compressed": per_section_tokens(comp, r"^§(\d{1,2})\b", encoder),
            }
        except TokenizerUnavailable as exc:
            per_section = {
                "source": {}, "compressed": {}, "status": "INCOMPLETE",
                "tokenizer_error": type(exc).__name__,
            }
    structure = evaluation["V5_structure"]
    verdict = {
        "deliverable": os.path.basename(deliver_path),
        "source_sha256": sha256_text(src),
        "compressed_sha256": sha256_text(comp),
        "V1_stem_coverage": {
            "source_stems": rep.source_stems,
            "covered": rep.literal_hits + rep.lexicon_hits,
            "uncovered": rep.uncovered, "ratio": rep.stem_coverage,
            "status": evaluation["V1_stem_coverage"]["status"],
        },
        "V2_directive_anchoring": {
            "atoms": len(rep.atom_rows), "weak": len(rep.weak_atoms),
            "mean_coverage": rep.atom_coverage_mean,
            "min_coverage": rep.atom_coverage_min,
            "status": evaluation["V2_atom_coverage"]["status"],
        },
        "V3_urgency_tiers": {
            "tiers": tiers, "preserved": rep.weight_mass_preserved,
            "status": evaluation["V3_weight_mass"]["status"],
        },
        "V4_literals_pipelines": {
            "status": evaluation["V4_literals"]["status"],
            "missing": evaluation["V4_literals"]["missing"],
            "missing_numerals": evaluation["V4_literals"].get("missing_numerals", []),
            "broken_pipelines": evaluation["V4_literals"]["broken_pipelines"],
        },
        "V5_structure": {
            "sections": len([text for _, text in lines if re.match(r"^§\d+\b", text)]),
            "gates": sum(1 for _, text in lines if re.match(r"^G(?:\s|:)", text)),
            "status": structure["status"],
            "duplicate_sections": structure["duplicate_sections"],
            "section_order_valid": structure["section_order_valid"],
        },
        "metrics": metrics,
        "per_section_tokens": per_section,
        "independent_verifier_exit_code": verifier_rc,
        "independent_verifier_status": (
            "PASS" if verifier_rc == 0
            else "BLOCKED" if verifier_rc is None or verifier_rc == 2
            else evaluation.get("OVERALL")
            if evaluation.get("OVERALL") in {"INCOMPLETE", "BLOCKED"} else "FAIL"
        ),
        "independent_verifier_error": verifier_error,
        "COMPLETENESS": evaluation.get("COMPLETENESS", "INCOMPLETE"),
        "published": False,
    }
    gate_keys = (
        "V1_stem_coverage", "V2_directive_anchoring", "V3_urgency_tiers",
        "V4_literals_pipelines", "V5_structure",
    )
    gate_statuses = [verdict[key]["status"] for key in gate_keys]
    gates_complete = bool(rows) and all(status == "PASS" for status in gate_statuses)
    measurements_complete = (
        evaluation.get("COMPLETENESS") == "COMPLETE"
        and per_section.get("status") != "INCOMPLETE"
        and metrics.get("tokenizer_status") != "INCOMPLETE"
    )
    if "FAIL" in gate_statuses:
        verdict["OVERALL"] = "FAIL"
    elif "BLOCKED" in gate_statuses:
        verdict["OVERALL"] = "BLOCKED"
    elif not gates_complete or not measurements_complete:
        verdict["OVERALL"] = (
            "BLOCKED" if verifier_rc is None or verifier_rc == 2 else "INCOMPLETE"
        )
    elif verifier_rc == 0:
        verdict["OVERALL"] = "PASS"
    elif verifier_rc is None or verifier_rc == 2:
        verdict["OVERALL"] = "BLOCKED"
    else:
        verdict["OVERALL"] = "FAIL"
    verdict["COMPLETENESS"] = "COMPLETE" if measurements_complete else "INCOMPLETE"
    return verdict, rows


def _render_release_report(verdict: dict, rows: list[dict]) -> str:
    """Render the report from the same in-memory release and existing evidence."""
    try:
        from .make_report import render_report
    except ImportError:  # pragma: no cover - direct script execution
        from make_report import render_report
    damage = load_json(os.path.join(E, "ablation_damage_examples.json"))
    optimizer = load_json(os.path.join(E, "optimizer_log.json"))
    ablation_path = os.path.join(ROOT, "build", "ablation_free_optimizer.md")
    ablation_text = read_text(ablation_path, max_bytes=MAX_FILE_BYTES) if os.path.exists(ablation_path) else None
    return render_report(verdict, rows, damage, optimizer, ablation_text)


def main(comp_path: str | None = None, deliver_path: str | None = None, *,
         encoders=None, allow_network: bool = False, emit: bool = True) -> dict:
    if comp_path is None:
        comp_path = FINAL_SRC if os.path.exists(FINAL_SRC) else DELIVER
    comp_path = os.path.abspath(os.fspath(comp_path))
    deliver_path = os.path.abspath(os.fspath(deliver_path or DELIVER))
    deliver_path = ensure_within(deliver_path, HOME)
    src_path = os.path.join(ROOT, "source", "SOURCE_VERBATIM.md")
    canonical_deliver = os.path.abspath(DELIVER)
    if paths_refer_to_same_file(deliver_path, src_path):
        raise AuditInputError("deliverable must not alias the source document")
    if (
        os.path.abspath(comp_path) == os.path.abspath(deliver_path)
        and os.path.abspath(deliver_path) != canonical_deliver
    ):
        raise AuditInputError("custom in-place release output is not allowed")
    if os.path.abspath(deliver_path) != canonical_deliver and os.path.lexists(deliver_path):
        raise AuditInputError("refusing to overwrite an existing non-canonical deliverable")
    src = read_text(src_path, max_bytes=MAX_FILE_BYTES)
    comp = read_text(comp_path, max_bytes=MAX_FILE_BYTES)
    evaluation, rep = evaluate_compression(
        comp_path, encoders=encoders, allow_network=allow_network,
        src_text=src, comp_text=comp,
    )
    encoder = _load_encoder(encoders, allow_network)
    verifier_rc, verifier_error = _independent_verifier(
        comp_path, allow_network, expected_sha256=sha256_text(comp),
        expected_source_sha256=sha256_text(src),
    )
    verdict, rows = _release_verdict(
        evaluation, rep, src, comp, deliver_path, encoder, verifier_rc, verifier_error,
    )
    if not emit or verdict["OVERALL"] != "PASS":
        return verdict

    # The input and output may be the same only for the canonical fallback;
    # in that case the bytes are already identical and no write is needed.
    same_file = paths_refer_to_same_file(comp_path, deliver_path)
    if same_file and comp_path != deliver_path:
        raise AuditInputError("input and output resolve to the same file")
    try:
        report = _render_release_report(verdict, rows)
    except (AuditInputError, OSError, TypeError, ValueError, AttributeError, KeyError, IndexError) as exc:
        verdict["OVERALL"] = "FAIL"
        verdict["published"] = False
        verdict["report_status"] = "BLOCKED"
        verdict["report_error"] = type(exc).__name__
        return verdict
    verdict["report_status"] = "PASS"
    verdict["published"] = True
    outputs: dict[str, bytes] = {}
    ablation_path = os.path.join(ROOT, "build", "ablation_free_optimizer.md")
    protected_inputs = {
        os.path.abspath(path) for path in (
            comp_path, src_path,
            os.path.join(E, "ablation_damage_examples.json"),
            os.path.join(E, "optimizer_log.json"),
            ablation_path,
        )
    }

    def put_output(path: str, data: bytes) -> None:
        path = os.path.abspath(path)
        if any(paths_refer_to_same_file(path, protected) for protected in protected_inputs):
            raise AuditInputError("release output aliases an input")
        if any(paths_refer_to_same_file(path, existing) for existing in outputs):
            raise AuditInputError("release outputs alias each other")
        if path in outputs:
            raise AuditInputError("duplicate release output path")
        outputs[path] = data

    if not same_file:
        put_output(deliver_path, comp.encode("utf-8"))
    put_output(os.path.join(E, "atom_ledger.csv"), _ledger_text(rows).encode("utf-8"))
    put_output(os.path.join(E, "metrics.json"), json_bytes(redact_structure({
        "metrics": verdict["metrics"], "per_section_tokens": verdict["per_section_tokens"],
    })))
    put_output(os.path.join(E, "verdict_final.json"), json_bytes(redact_structure(verdict)))
    put_output(os.path.join(E, "VERIFICATION_REPORT.md"), report.encode("utf-8"))
    manifest_path = os.path.join(E, "MANIFEST.sha256")
    manifest = _manifest_entries(deliver_path, outputs)
    put_output(manifest_path, ("\n".join(manifest) + "\n").encode("utf-8"))
    try:
        write_files_atomic(outputs, root=HOME)
    except (AuditInputError, OSError, TypeError, ValueError) as exc:
        verdict["OVERALL"] = "FAIL"
        verdict["published"] = False
        verdict["publish_error"] = type(exc).__name__
        return verdict
    return verdict


def cli(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compressed", dest="comp_path")
    parser.add_argument("--output", dest="deliver_path")
    parser.add_argument("--no-emit", action="store_true")
    parser.add_argument("--allow-tiktoken-network", action="store_true")
    args = parser.parse_args(argv)
    try:
        verdict = main(
            args.comp_path, args.deliver_path, emit=not args.no_emit,
            allow_network=args.allow_tiktoken_network,
        )
    except (AuditInputError, OSError, TypeError, ValueError) as exc:
        print(json.dumps({"OVERALL": "BLOCKED", "error": type(exc).__name__}))
        return 2
    print(json.dumps(
        redact_structure(verdict), ensure_ascii=False, indent=1, allow_nan=False,
    ))
    return 0 if verdict["OVERALL"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(cli())
