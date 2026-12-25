#!/usr/bin/env python3
"""Adversarial coverage verifier for the compressed mandate.

Checks, in order:
  V1 stem coverage      : every source content stem present literally or via LEXICON
  V2 atom coverage      : every directive atom anchored to >=1 compressed line
  V3 weight mass        : urgency tiers W1..W5 fully represented
  V4 invariant literals : numbers, status labels, named tools, pipelines, laws
  V5 structure          : all 14 sections + gates present exactly once/in order
  V6 metrics            : char/token compression ratios (optional BPE metrics
                          are explicitly INCOMPLETE when their data is unavailable)

Exit status 0 only when V1..V5 are clean and V6 measurements are complete.
V6-unavailable clean structural checks return INCOMPLETE; input/parse failures
return 2 and never overwrite evidence with an apparently successful result.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
from collections import Counter

try:  # Support both direct execution and package imports.
    from .forensic_core import (
        atomize, verify, load_lexicon, ratio_block, find_literal, numerals,
    )
    from ._audit_common import (
        AuditInputError, MAX_FILE_BYTES, ensure_within, json_bytes, paths_refer_to_same_file,
        read_text, redact_secrets, redact_structure, write_files_atomic,
    )
except ImportError:  # pragma: no cover - direct script execution
    from forensic_core import atomize, verify, load_lexicon, ratio_block, find_literal, numerals
    from _audit_common import (
        AuditInputError, MAX_FILE_BYTES, ensure_within, json_bytes, paths_refer_to_same_file,
        read_text, redact_secrets, redact_structure, write_files_atomic,
    )

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMP = os.path.abspath(os.path.join(ROOT, "..", "OMNI-AUDIT_COMPRESSED.md"))

# ---- V4 invariant literals that MUST survive compression verbatim -----------
REQUIRED_LITERALS = [
    "seven", "28", "SHA-256", "PASS", "FAIL", "BLOCKED", "SKIP", "INCOMPLETE",
    "CONFIRMED MATCH", "CONFIRMED MISMATCH", "UNRESOLVED", "NOT ANALYZED",
    "IMPLEMENTED+VERIFIED", "IMPLEMENTED+PARTIALLY_VERIFIED", "NOT_IMPLEMENTED",
    "NOT_APPLICABLE", "GitHub Actions", "CodeQL", "SARIF", "SBOM", "SCA",
    "IDOR", "a11y", "ZIP", "AST", "NUL", "JSON", "Markdown", "JavaScript",
    "TypeScript", "Python", "Go", "Rust", "ChatGPT", "Code Interpreter",
    "GitHub", "Actions", "IR", "HTTP", "API", "CI",
    "ONE", "ALL", "NEVER", "THREE", "execution law", "response law",
    "output contract", "hard stop",
]
REQUIRED_PIPELINES = [
    ["source-first", "forensic reconciliation", "architectural integration",
     "executable implementation", "adversarial verification", "repair", "verified delivery"],
    ["repository discovery", "source/manifest analysis", "static verification",
     "language/dependency gates", "API/security/integration analysis",
     "applicable runtime verification", "gate reconciliation", "forensic reporting",
     "CI disposition/artifact delivery"],
    ["coverage", "correctness", "precision", "security", "resource efficiency",
     "integration depth", "reproducibility", "evidence integrity", "usability"],
    ["diagnose", "repair", "rerun affected tests", "run integration/regression checks",
     "record actual evidence"],
]
GATE_KEYS = (
    "V1_stem_coverage", "V2_atom_coverage", "V3_weight_mass",
    "V4_literals", "V5_structure",
)


def comp_line_index(text: str):
    if not isinstance(text, str):
        raise TypeError("text must be str")
    out = []
    n = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        n += 1
        out.append((f"L{n:03d}", raw.strip()))
    return out


def _structure(lines, src: str, atoms=None) -> dict:
    """Validate actual line anchors, not arbitrary occurrences in prose."""
    headers = []
    canonical_headers = True
    for lid, text in lines:
        match = re.match(r"^§(\d+)(?:\s|$)", text)
        if match:
            number = int(match.group(1))
            headers.append((lid, number))
            canonical_headers = canonical_headers and match.group(1) == str(number)
    numbers = [number for _, number in headers]
    counts = Counter(numbers)
    expected = list(range(1, 15))
    missing = [f"§{number}" for number in expected if number not in counts]
    duplicates = sorted(number for number, count in counts.items() if count > 1)
    unexpected = sorted(number for number in counts if number not in expected)
    gates = []
    gate_sections = []
    current_section = "0"
    for lid, text in lines:
        section_match = re.match(r"^§(\d+)(?:\s|$)", text)
        if section_match:
            current_section = section_match.group(1)
        if re.match(r"^G(?:\s|:)", text):
            gates.append(text)
            gate_sections.append(current_section)
    source_gates = len(re.findall(r"\*\*GATE:\*\*", src))
    expected_gate_sections = (
        [atom.section for atom in atoms if atom.kind == "gate"]
        if atoms is not None else [str(number) for number in range(1, len(gates) + 1)]
    )
    okay = (
        numbers == expected
        and canonical_headers
        and not duplicates
        and not unexpected
        and source_gates > 0
        and len(gates) == source_gates
        and gate_sections == expected_gate_sections
    )
    return {
        "missing_sections": missing,
        "duplicate_sections": duplicates,
        "unexpected_sections": unexpected,
        "section_order_valid": numbers == expected,
        "canonical_headers": canonical_headers,
        "gates_source": source_gates,
        "gates_compressed": len(gates),
        "gate_sections": gate_sections,
        "expected_gate_sections": expected_gate_sections,
        "status": "PASS" if okay else "FAIL",
    }


def evaluate(comp_path: str, *, encoders=None, allow_network: bool = False,
             src_text: str | None = None, comp_text: str | None = None):
    """Return (verdict, coverage report) without writing any files.

    Callers that already read an input can supply the exact text snapshot;
    this avoids a time-of-check/time-of-use change between hashing and analysis.
    """
    src_path = os.path.join(ROOT, "source", "SOURCE_VERBATIM.md")
    src = read_text(src_path, max_bytes=MAX_FILE_BYTES) if src_text is None else src_text
    comp = read_text(comp_path, max_bytes=MAX_FILE_BYTES) if comp_text is None else comp_text
    if not isinstance(src, str) or not isinstance(comp, str):
        raise TypeError("source and compressed text must be str")
    lex = load_lexicon(os.path.join(ROOT, "tools", "lexicon.json"))
    lex = {k: v for k, v in lex.items() if not k.startswith("_")}

    atoms = atomize(src)
    lines = comp_line_index(comp)
    # The globally-binding preamble is every nonblank line before §1.
    gids = set()
    for lid, txt in lines:
        if re.match(r"^§1(?:\s|$)", txt):
            break
        gids.add(lid)
    secs, cur = [], "0"
    for lid, txt in lines:
        match = re.match(r"^§(\d+)\b", txt)
        if match:
            cur = match.group(1)
        secs.append(cur)
    rep = verify(
        atoms, comp, lex, lines, global_line_ids=gids, line_sections=secs
    )

    missing_lit = [lit for lit in REQUIRED_LITERALS if find_literal(comp, lit) is None]
    missing_numerals = [
        value for value in numerals(src) if find_literal(comp, value) is None
    ]
    broken_pipes = []
    for pipe in REQUIRED_PIPELINES:
        position = 0
        for segment in pipe:
            match = find_literal(comp, segment, position)
            if match is None:
                broken_pipes.append({"pipeline": " -> ".join(pipe), "failed_at": segment})
                break
            position = match.end()

    if not rep.source_stems or not rep.atom_rows:
        v1_status = "INCOMPLETE"
        v2_status = "INCOMPLETE"
    else:
        v1_status = "PASS" if not rep.uncovered else "FAIL"
        v2_status = "PASS" if not rep.weak_atoms else "FAIL"
    tiers_complete = len(rep.weight_mass_preserved) == 5
    v3_status = (
        "PASS" if tiers_complete and all(v == 1.0 for v in rep.weight_mass_preserved.values())
        else "FAIL" if tiers_complete else "INCOMPLETE"
    )
    metrics = ratio_block(src, comp, allow_network=allow_network, encoders=encoders)
    token_metrics_complete = (
        # ratio_block omits the status field on its original numeric-only
        # success schema and writes INCOMPLETE explicitly on any error.
        metrics.get("tokenizer_status", "PASS") == "PASS"
        and all(
            name in metrics for name in ("chars", "words", "lines", "o200k_base", "cl100k_base")
        )
        and not metrics.get("zero_source_metrics")
    )
    verdict = {
        "source_sha256": hashlib.sha256(src.encode("utf-8")).hexdigest(),
        "input_sha256": hashlib.sha256(comp.encode("utf-8")).hexdigest(),
        "V1_stem_coverage": {
            "source_stems": rep.source_stems, "literal": rep.literal_hits,
            "lexicon": rep.lexicon_hits, "coverage": rep.stem_coverage,
            "uncovered_count": len(rep.uncovered), "uncovered": rep.uncovered,
            "status": v1_status,
        },
        "V2_atom_coverage": {
            "atoms": len(rep.atom_rows), "mean": rep.atom_coverage_mean,
            "min": rep.atom_coverage_min, "weak_count": len(rep.weak_atoms),
            "global_scope_lines": sorted(gids),
            "hoisted_atoms": sum(1 for row in rep.atom_rows if row["hoisted"]),
            "status": v2_status,
        },
        "V3_weight_mass": {
            "fully_covered_by_tier": rep.weight_mass_preserved,
            "status": v3_status,
        },
        "V4_literals": {
            "missing": missing_lit, "missing_numerals": missing_numerals,
            "broken_pipelines": broken_pipes,
            "status": (
                "PASS" if not missing_lit and not missing_numerals and not broken_pipes
                else "FAIL"
            ),
        },
        "V5_structure": _structure(lines, src, atoms),
        "V6_metrics": metrics,
        "V6_status": "PASS" if token_metrics_complete else "INCOMPLETE",
    }
    gate_statuses = [verdict[key]["status"] for key in GATE_KEYS]
    verdict["COMPLETENESS"] = "COMPLETE" if token_metrics_complete else "INCOMPLETE"
    if "FAIL" in gate_statuses:
        verdict["OVERALL"] = "FAIL"
    elif "BLOCKED" in gate_statuses:
        verdict["OVERALL"] = "BLOCKED"
    elif any(status != "PASS" for status in gate_statuses) or not token_metrics_complete:
        # Incomplete inspection is not a demonstrated failure and must never
        # be collapsed into either a pass or a fabricated failure.
        verdict["OVERALL"] = "INCOMPLETE"
    else:
        verdict["OVERALL"] = "PASS"
    return verdict, rep


def _evidence_tag(comp_path: str, comp: str) -> str:
    """Keep familiar names stable while preventing filename/control-character injection."""
    base = os.path.basename(os.fspath(comp_path))
    if base.endswith(".md"):
        base = base[:-3]
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", base).strip("._")
    if not safe or safe in {".", ".."}:
        safe = "input"
    # Release-tree names retain their established evidence filenames.  Inputs
    # from other directories receive a content-derived suffix so equal
    # basenames cannot overwrite one another's evidence.
    stable_dirs = {os.path.dirname(DEFAULT_COMP), os.path.join(ROOT, "build")}
    if safe != base or os.path.dirname(os.path.abspath(os.fspath(comp_path))) not in stable_dirs:
        safe = f"{safe}-{hashlib.sha256(comp.encode('utf-8')).hexdigest()[:12]}"
    return safe


def _print_summary(verdict: dict) -> None:
    printable = {}
    for key, value in verdict.items():
        if key == "V1_stem_coverage":
            printable[key] = {**value, "uncovered": value.get("uncovered", [])[:400]}
        else:
            printable[key] = value
    print(json.dumps(
        redact_structure(printable), ensure_ascii=False, indent=1, allow_nan=False,
    ))


def main(comp_path: str = DEFAULT_COMP, emit: bool = True, *, encoders=None,
         allow_network: bool = False, expected_sha256: str | None = None,
         expected_source_sha256: str | None = None) -> int:
    try:
        src = read_text(os.path.join(ROOT, "source", "SOURCE_VERBATIM.md"), max_bytes=MAX_FILE_BYTES)
        comp = read_text(comp_path, max_bytes=MAX_FILE_BYTES)
        if expected_sha256 is not None:
            actual = hashlib.sha256(comp.encode("utf-8")).hexdigest()
            if not isinstance(expected_sha256, str) or not hmac.compare_digest(actual, expected_sha256):
                raise AuditInputError("input hash changed before independent verification")
        if expected_source_sha256 is not None:
            actual_source = hashlib.sha256(src.encode("utf-8")).hexdigest()
            if (
                not isinstance(expected_source_sha256, str)
                or not hmac.compare_digest(actual_source, expected_source_sha256)
            ):
                raise AuditInputError("source hash changed before independent verification")
        verdict, rep = evaluate(
            comp_path, encoders=encoders, allow_network=allow_network,
            src_text=src, comp_text=comp,
        )
    except (AuditInputError, OSError, TypeError, ValueError) as exc:
        # Do not emit a partial verdict for an unreadable/malformed input.
        print(json.dumps({
            "OVERALL": "BLOCKED",
            "error": f"{type(exc).__name__}: {redact_secrets(exc)}",
        }, ensure_ascii=False))
        return 2

    if emit:
        try:
            tag = _evidence_tag(comp_path, comp)
            evidence = os.path.join(ROOT, "evidence")
            verdict_path = ensure_within(os.path.join(evidence, f"verdict_{tag}.json"), ROOT)
            ledger_path = ensure_within(os.path.join(evidence, f"atom_ledger_{tag}.json"), ROOT)
            if paths_refer_to_same_file(comp_path, verdict_path) or paths_refer_to_same_file(comp_path, ledger_path):
                raise AuditInputError("input and evidence outputs must be different files")
            write_files_atomic({
                verdict_path: json_bytes(redact_structure(verdict)),
                ledger_path: json_bytes(redact_structure(rep.atom_rows)),
            }, root=ROOT)
        except (AuditInputError, OSError, TypeError, ValueError) as exc:
            print(json.dumps({"OVERALL": "BLOCKED", "error": type(exc).__name__}))
            return 2
    _print_summary(verdict)
    if rep.weak_atoms:
        print("\n--- WEAK ATOMS (coverage below threshold) ---", file=sys.stderr)
        for weak in rep.weak_atoms[:60]:
            text = redact_secrets(weak.get("text", "")).replace("\r", " ").replace("\n", " ")
            message = (
                f"  {weak.get('atom_id')} W{weak.get('weight')} "
                f"total={weak.get('coverage')} core={weak.get('local_core')} "
                f"glob_only={weak.get('global_only')} span={weak.get('anchors')}\n"
                f"     missing={weak.get('missing_global')}  {text[:150]}"
            )
            print(redact_secrets(message), file=sys.stderr)
    return 0 if verdict["OVERALL"] == "PASS" else 1


def cli(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comp_path", nargs="?", default=DEFAULT_COMP)
    parser.add_argument("--no-emit", action="store_true", help="do not write evidence files")
    parser.add_argument(
        "--allow-tiktoken-network", action="store_true",
        help="explicitly permit tiktoken to download uncached BPE data",
    )
    parser.add_argument("--expected-sha256")
    parser.add_argument("--expected-source-sha256")
    args = parser.parse_args(argv)
    return main(
        args.comp_path, emit=not args.no_emit, allow_network=args.allow_tiktoken_network,
        expected_sha256=args.expected_sha256,
        expected_source_sha256=args.expected_source_sha256,
    )


if __name__ == "__main__":
    sys.exit(cli())
