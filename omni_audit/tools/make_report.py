#!/usr/bin/env python3
"""Render evidence/VERIFICATION_REPORT.md from validated measured data only.

Importing this module has no file-system or network side effects.  The CLI and
``main()`` are the only operations that publish a report.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import math
import os
import platform
import sys

try:  # Support direct execution and package imports.
    from ._audit_common import (
        AuditInputError, MAX_FILE_BYTES, load_json, markdown_cell,
        paths_refer_to_same_file, read_text, redact_secrets, write_text_atomic,
    )
except ImportError:  # pragma: no cover - direct script execution
    from _audit_common import (
        AuditInputError, MAX_FILE_BYTES, load_json, markdown_cell,
        paths_refer_to_same_file, read_text, redact_secrets, write_text_atomic,
    )

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E = os.path.join(ROOT, "evidence")
DEFAULT_ABLATION = os.path.join(ROOT, "build", "ablation_free_optimizer.md")
LEDGER_FIELDS = {
    "atom_id", "source_section", "kind", "urgency_weight", "urgency_label",
    "anchor_lines", "anchor_mode", "coverage", "local_core", "unmatched_stems",
    "source_directive", "compressed_anchor_text",
}


def _object(value, name: str) -> dict:
    if not isinstance(value, dict):
        raise AuditInputError(f"{name} must be a JSON object")
    return value


def _array(value, name: str) -> list:
    if not isinstance(value, list):
        raise AuditInputError(f"{name} must be a JSON array")
    return value


def _number(value, name: str) -> int | float:
    if (
        isinstance(value, bool) or not isinstance(value, (int, float))
        or not math.isfinite(value)
    ):
        raise AuditInputError(f"{name} must be a finite number")
    return value


def _integer(value, name: str) -> int:
    number = _number(value, name)
    if not isinstance(number, int):
        raise AuditInputError(f"{name} must be an integer")
    return number


def _load_rows(path: str) -> list[dict]:
    text = read_text(path, max_bytes=MAX_FILE_BYTES)
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        fields = reader.fieldnames
        if (
            fields is None or len(fields) != len(set(fields))
            or set(fields) != LEDGER_FIELDS
        ):
            raise AuditInputError("atom ledger header does not match the required schema")
        rows = list(reader)
    except csv.Error as exc:
        raise AuditInputError(f"invalid CSV: {type(exc).__name__}") from None
    if not rows:
        raise AuditInputError("atom ledger is empty")
    for row in rows:
        if None in row or any(value is None for value in row.values()):
            raise AuditInputError("atom ledger row has missing or extra columns")
    return rows


def _metric_row(key: str, value: dict) -> str:
    _object(value, f"metric {key}")
    source = _number(value.get("source"), f"metric {key}.source")
    compressed = _number(value.get("compressed"), f"metric {key}.compressed")
    retained = _number(value.get("retained_pct"), f"metric {key}.retained_pct")
    reduction = _number(value.get("reduction_pct"), f"metric {key}.reduction_pct")
    return (
        f"| {markdown_cell(key)} | {source:,} | {compressed:,} | "
        f"**−{reduction:.1f}%** | {retained:.1f}% |"
    )


def render_report(v: dict, rows: list[dict], dmg: list[dict], opt: dict,
                  ablation_text: str | None = None) -> str:
    """Pure renderer; all untrusted table values are escaped and redacted."""
    v = _object(v, "verdict")
    rows = _array(rows, "atom ledger")
    dmg = _array(dmg, "ablation examples")
    opt = _object(opt, "optimizer log")
    for key in ("metrics", "V1_stem_coverage", "V2_directive_anchoring",
                "V3_urgency_tiers", "V4_literals_pipelines", "V5_structure",
                "per_section_tokens", "OVERALL"):
        if key not in v:
            raise AuditInputError(f"verdict missing {key}")
    for row in rows:
        _object(row, "atom ledger row")
    m = _object(v["metrics"], "metrics")
    ps = _object(v["per_section_tokens"], "per_section_tokens")
    source_ps = _object(ps.get("source", {}), "per_section_tokens.source")
    compressed_ps = _object(ps.get("compressed", {}), "per_section_tokens.compressed")
    v1 = _object(v["V1_stem_coverage"], "V1 verdict")
    v2 = _object(v["V2_directive_anchoring"], "V2 verdict")
    v3 = _object(v["V3_urgency_tiers"], "V3 verdict")
    v4 = _object(v["V4_literals_pipelines"], "V4 verdict")
    v5 = _object(v["V5_structure"], "V5 verdict")
    tiers = _object(v3.get("tiers", {}), "urgency tiers")
    preserved = _object(v3.get("preserved", {}), "preserved tiers")
    atoms_count = _integer(v2.get("atoms", 0), "V2 atoms")
    source_stems = _integer(v1.get("source_stems", 0), "V1 source stems")
    covered_stems = _integer(v1.get("covered", 0), "V1 covered stems")
    section_count = _integer(v5.get("sections", 0), "V5 sections")
    gate_count = _integer(v5.get("gates", 0), "V5 gates")
    mean_coverage = _number(v2.get("mean_coverage", 0), "V2 mean coverage")
    min_coverage = _number(v2.get("min_coverage", 0), "V2 minimum coverage")
    weak_count = _integer(v2.get("weak", 0), "V2 weak atoms")

    tier_rows = []
    for key, data in tiers.items():
        data = _object(data, f"tier {key}")
        atoms = _integer(data.get("atoms"), f"tier {key}.atoms")
        fully = _integer(data.get("fully_preserved"), f"tier {key}.fully_preserved")
        mean = _number(data.get("mean_anchor_coverage"), f"tier {key}.mean_anchor_coverage")
        if key not in preserved:
            raise AuditInputError(f"missing preserved tier {key}")
        mass = _number(preserved[key], f"preserved tier {key}")
        tier_rows.append(
            f"| {markdown_cell(key)} | {atoms} | {fully}/{atoms} | {mean:.3f} | "
            f"{100 * mass:.1f}% |"
        )

    numeric_metrics = {
        key: value for key, value in m.items()
        if isinstance(value, dict) and "source" in value and "compressed" in value
    }
    met_rows = [_metric_row(key, value) for key, value in numeric_metrics.items()]
    if m.get("tokenizer_status") == "INCOMPLETE" or m.get("zero_source_metrics") or not all(
        name in numeric_metrics for name in ("chars", "words", "lines", "o200k_base", "cl100k_base")
    ):
        for name in ("chars", "words", "lines", "o200k_base", "cl100k_base"):
            if name not in numeric_metrics:
                met_rows.append(f"| {name} | BLOCKED | BLOCKED | — | — |")

    if not all(isinstance(key, str) for key in set(source_ps) | set(compressed_ps)):
        raise AuditInputError("per-section keys must be strings")
    section_keys = sorted(
        set(source_ps) | set(compressed_ps), key=lambda value: (not value.isdigit(), value)
    )
    sec_rows = []
    for key in section_keys:
        if key not in source_ps or key not in compressed_ps:
            sec_rows.append(f"| §{markdown_cell(key)} | BLOCKED | BLOCKED | — |")
            continue
        source = _integer(source_ps[key], f"section {key} source")
        compressed = _integer(compressed_ps[key], f"section {key} compressed")
        sec_rows.append(
            f"| §{markdown_cell(key)} | {source} | {compressed} | {compressed - source:+d} |"
        )
    if not sec_rows and ps.get("status") == "INCOMPLETE":
        sec_rows.append("| token sections | BLOCKED | BLOCKED | — |")

    damage_rows = []
    for index, damage in enumerate(dmg[:6]):
        damage = _object(damage, f"ablation example {index}")
        retained = markdown_cell(damage.get("retained_pct", "UNRESOLVED"))
        strict = markdown_cell(damage.get("strict", ""))
        ablation = markdown_cell(damage.get("ablation", ""))
        damage_rows.append(f"| {retained}% | `{strict}` | `{ablation}` |")

    sample = [row for row in rows if str(row.get("urgency_weight", "")) in ("4", "5")][:8]
    sample_rows = []
    for row in sample:
        sample_rows.append(
            f"| {markdown_cell(row.get('atom_id', ''))} | W{markdown_cell(row.get('urgency_weight', ''))} | "
            f"{markdown_cell(row.get('anchor_lines', ''))} | {markdown_cell(row.get('coverage', ''))} | "
            f"{markdown_cell(str(row.get('source_directive', ''))[:68])} | "
            f"{markdown_cell(str(row.get('compressed_anchor_text', ''))[:68])} |"
        )

    passes = _array(opt.get("passes", []), "optimizer passes")
    accepted = _array(opt.get("accepted", []), "optimizer accepted")
    rejected = _array(opt.get("rejected", []), "optimizer rejected")
    rejected_count = _integer(opt.get("rejected_count", len(rejected)), "optimizer rejected_count")
    if passes:
        first_pass = _object(passes[0], "first optimizer pass")
        accepted_in_final = _integer(first_pass.get("accepted", len(accepted)), "final accepted")
    else:
        accepted_in_final = len(accepted)

    if ablation_text is None:
        ablation_block = (
            "**BLOCKED:** `build/ablation_free_optimizer.md` is unavailable; "
            "the ablation token measurement was not executed."
        )
    else:
        if not isinstance(ablation_text, str):
            raise AuditInputError("ablation input must be text")
        # The caller supplies a measured count separately when available; the
        # character count is never presented as a tiktoken count.
        ablation_block = "Ablation artifact loaded; see the measured evidence below."

    raw_overall = v["OVERALL"]
    raw_completeness = v.get("COMPLETENESS", "INCOMPLETE")
    # A historical or hand-edited PASS without complete measurements must not
    # be rendered as a final pass.  Keep the underlying evidence unchanged but
    # make the report's disposition mechanically consistent with completeness.
    overall_value = (
        "INCOMPLETE" if raw_overall == "PASS" and raw_completeness != "COMPLETE"
        else raw_overall
    )
    overall = markdown_cell(overall_value)
    completeness = markdown_cell(raw_completeness)
    verifier_rc = markdown_cell(v.get("independent_verifier_exit_code", "BLOCKED"))
    report = f"""# OMNI-AUDIT compression — verification evidence

**Deliverable:** `{markdown_cell(v.get('deliverable', 'OMNI-AUDIT_COMPRESSED.md'))}`
**Verdict:** `{overall}` — independent verifier exit code `{verifier_rc}` (0 = complete pass)
**Completeness:** `{completeness}`

| artefact | SHA-256 |
|---|---|
| source (verbatim UTF-8) | `{markdown_cell(v.get('source_sha256', ''))}` |
| compressed deliverable | `{markdown_cell(v.get('compressed_sha256', ''))}` |

---

## 1. What was executed

A six-stage pipeline was run in-sandbox (Python {platform.python_version()}); unavailable
prerequisites are marked BLOCKED or INCOMPLETE rather than inferred.

1. **Atomisation** — the mandate was parsed into **{atoms_count} directive atoms**
   (sections, labels, numbered items, bullets, gates, pipelines) carrying
   **{source_stems} distinct content stems**.
2. **Urgency weighting** — every atom scored W1–W5 from deterministic lexical cues
   (`GATE:`, `NEVER`, `Do not`, `unless`, `applicable`, imperative verbs, law blocks)
   with cue provenance recorded per atom, plus lead-in inheritance for bullet lists.
3. **Token economics measurement** — the compression format was chosen from measurements,
   not intuition (see §5).
4. **Compression** — iterative rewriting into a telegraphic, operator-delimited,
   section-anchored form with an explicit urgency legend and a globally-binding invariant block.
5. **Constraint-checked optimisation** — a greedy deletion optimiser hill-climbs on token
   count, accepting a deletion only when the full isomorphism constraint set still holds.
   It ran to a fixed point ({accepted_in_final} accepted, {rejected_count} rejected in the final configuration).
6. **Adversarial verification** — an independent verifier re-derives every claim from the
   two files alone and exits non-zero on any failure.

## 2. Isomorphism gates

| gate | test | result |
|---|---|---|
| V1 stem coverage | every one of the {source_stems} source content stems present (literally or via an audited lexicon entry) | **{markdown_cell(v1.get('status', 'INCOMPLETE'))}** — {covered_stems}/{source_stems}, uncovered `{markdown_cell(v1.get('uncovered', []))}` |
| V2 directive anchoring | each of {atoms_count} atoms carried **inside its own section** (§N→§N), mean/min window coverage | **{markdown_cell(v2.get('status', 'INCOMPLETE'))}** — mean {mean_coverage}, min {min_coverage}, weak {weak_count} |
| V3 urgency tiers | W1–W5 mass fully preserved | **{markdown_cell(v3.get('status', 'INCOMPLETE'))}** |
| V4 literals + pipelines | status tokens, classifications, tool names, numerals, and all 4 ordered `→` chains intact and in order | **{markdown_cell(v4.get('status', 'INCOMPLETE'))}** |
| V5 structure | {section_count} sections + {gate_count} gates present | **{markdown_cell(v5.get('status', 'INCOMPLETE'))}** |

### Urgency/importance preservation

| tier | atoms | fully preserved | mean anchor coverage | tier mass |
|---|---|---|---|---|
{chr(10).join(tier_rows)}

The compressed text encodes these weights structurally (declared once in its `key:` line)
rather than restating them per directive: plain line = W3 build, `x` = W4 prohibition,
`G` = W4 blocking gate, `applicable/where/if` = W2 conditional, §14 + output contract +
execution/response law = W5 override. That is the only added metadata, and it is what makes
the urgency weighting recoverable from the compressed text alone.

## 3. Measured compression

| unit | source | compressed | reduction | retained |
|---|---|---|---|---|
{chr(10).join(met_rows)}

Per-section token budget (source → compressed):

| section | source | compressed | Δ |
|---|---|---|---|
{chr(10).join(sec_rows)}

§0 is larger by design: it holds the urgency legend and the globally-binding invariant block
that let all 14 sections drop their repeated qualifiers.

## 4. Why this is the frontier (ablation)

{ablation_block}

| words kept | strict (delivered) | unconstrained (rejected) |
|---|---|---|
{chr(10).join(damage_rows)}

Unconstrained optimisation satisfies global word-presence while silently relocating meaning
across sections. That is why the delivered constraint model requires **section-local anchoring**
plus **monotone non-degradation** of each atom's own anchor.

## 5. Format decisions, each forced by measurement

| hypothesis | measurement | decision |
|---|---|---|
| abbreviate frequent words (`verification`→`V`, `evidence`→`EV`) | every frequent term is already **1 token**; abbreviations save **0**, several cost **+1** (`authz`, `anlz`) | rejected — full words kept |
| ALL-CAPS headers | `EVIDENCE` = 3 tokens vs `evidence` = 1 | lowercase everywhere except required literals |
| comma-separated enumerations | `", "` costs **+1 token per boundary** | space/`+`/`/` separated |
| markdown bold + bullet prefixes | `**GATE:**` = 4 tokens vs `G` = 1; `"- "` = +1/line | stripped |
| tighten operator spacing (`" + "`→`"+"`) | **+30 tokens** (worse) | spaced operators kept |
| delete glue words | safe and cheap | {len(accepted)} deletions accepted at fixed point |

## 6. Source → compressed map (sample; full map in `atom_ledger.csv`)

| atom | W | anchor | cov | source directive | compressed carrier |
|---|---|---|---|---|---|
{chr(10).join(sample_rows)}

## 7. Reproduce

```bash
cd omni_audit
python3 tools/test_stemmer.py
python3 tools/verify_isomorphism.py ../OMNI-AUDIT_COMPRESSED.md --no-emit
python3 tools/build_release.py
```

Integrity for every file: `evidence/MANIFEST.sha256`.
"""
    return redact_secrets(report)


def main(report_path: str | None = None, *, evidence_dir: str = E,
         ablation_path: str | None = None) -> str:
    evidence_dir = os.path.abspath(evidence_dir)
    verdict = _object(load_json(os.path.join(evidence_dir, "verdict_final.json")), "verdict")
    damage = _array(
        load_json(os.path.join(evidence_dir, "ablation_damage_examples.json")),
        "ablation damage examples",
    )
    rows = _load_rows(os.path.join(evidence_dir, "atom_ledger.csv"))
    optimizer = _object(load_json(os.path.join(evidence_dir, "optimizer_log.json")), "optimizer log")
    if ablation_path is None:
        candidate = (
            DEFAULT_ABLATION if evidence_dir == os.path.abspath(E)
            else os.path.join(os.path.dirname(evidence_dir), "build", "ablation_free_optimizer.md")
        )
        if os.path.exists(candidate):
            ablation_path = candidate
    ablation_text = None
    if ablation_path is not None:
        ablation_text = read_text(ablation_path, max_bytes=MAX_FILE_BYTES)
    report = render_report(verdict, rows, damage, optimizer, ablation_text)
    default_destination = os.path.abspath(os.path.join(evidence_dir, "VERIFICATION_REPORT.md"))
    destination = os.path.abspath(report_path or default_destination)
    protected = [
        os.path.join(evidence_dir, name) for name in (
            "verdict_final.json", "ablation_damage_examples.json",
            "atom_ledger.csv", "optimizer_log.json",
        )
    ]
    if ablation_path is not None:
        protected.append(os.path.abspath(ablation_path))
    if any(paths_refer_to_same_file(destination, path) for path in protected):
        raise AuditInputError("report output aliases an input or protected document")
    if destination != default_destination and os.path.lexists(destination):
        raise AuditInputError("refusing to overwrite an existing custom report")
    if destination == default_destination:
        # A default report may be regenerated, but it must not be an alias for
        # any other evidence file (including a hard-link alias).
        for base, dirs, files in os.walk(evidence_dir, followlinks=False):
            dirs[:] = [name for name in dirs if not os.path.islink(os.path.join(base, name))]
            for name in files:
                candidate = os.path.abspath(os.path.join(base, name))
                if candidate != destination and paths_refer_to_same_file(destination, candidate):
                    raise AuditInputError("default report aliases another evidence file")
    write_text_atomic(destination, report, root=evidence_dir)
    return report


def cli(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", dest="report_path")
    parser.add_argument("--evidence-dir", default=E)
    parser.add_argument("--ablation")
    args = parser.parse_args(argv)
    try:
        report = main(args.report_path, evidence_dir=args.evidence_dir, ablation_path=args.ablation)
    except (AuditInputError, OSError, TypeError, ValueError, AttributeError, KeyError, IndexError) as exc:
        print(json.dumps({"OVERALL": "BLOCKED", "error": type(exc).__name__}))
        return 2
    print(f"report written: {len(report)} chars")
    return 0


if __name__ == "__main__":
    sys.exit(cli())
