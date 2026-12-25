"""
forensic_core.py — Deterministic lexical/semantic instrumentation for the
OMNI-AUDIT prompt-compression mandate.

Provides:
  * normalization + conservative stemming (no aggressive conflation)
  * atomization of the source mandate into directive units
  * deterministic urgency/importance weighting (W1..W5) with cue provenance
  * content-stem extraction (the semantic invariant set)
  * explicit, auditable equivalence LEXICON (abbrev/synonym discharge)
  * coverage verification engine (source -> compressed isomorphism check)
  * token/char metrics (tiktoken o200k_base + cl100k_base)

Design law: a stem is only ever considered "covered" by (a) literal presence,
or (b) an explicitly declared LEXICON equivalence whose discharging token is
literally present in the compressed text. No fuzzy/probabilistic matching.
"""
from __future__ import annotations

import copy
import hashlib
import math
import os
import re
import stat
import unicodedata
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Set, Tuple

try:  # Direct script execution and package imports are both supported.
    from ._audit_common import AuditInputError, TokenizerUnavailable, load_json, tokenizer_encoder
except ImportError:  # pragma: no cover - exercised by direct script execution
    from _audit_common import AuditInputError, TokenizerUnavailable, load_json, tokenizer_encoder

# ----------------------------------------------------------------------------
# 0. Hashing / IO helpers
# ----------------------------------------------------------------------------

def sha256_text(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str, max_bytes: int | None = None) -> str:
    """Hash a regular file without following a final symlink.

    ``max_bytes`` is optional for compatibility with existing callers.  Entry
    points pass a bound so an accidentally huge artifact cannot exhaust memory
    or disk while being inspected.
    """
    if max_bytes is not None and (
        isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0
    ):
        raise ValueError("max_bytes must be a positive integer or None")
    try:
        filename = os.fsdecode(os.fspath(path))
    except TypeError:
        raise AuditInputError("path must be a string or path-like object") from None
    if not filename or "\0" in filename:
        raise AuditInputError("path must be non-empty and contain no NUL")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags)
    except OSError as exc:
        raise AuditInputError(f"cannot open input: {type(exc).__name__}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AuditInputError("input must be a regular file")
        if max_bytes is not None and info.st_size > max_bytes:
            raise AuditInputError("input exceeds the configured size bound")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise AuditInputError("input exceeds the configured size bound")
            h.update(chunk)
        return h.hexdigest()
    except AuditInputError:
        raise
    except OSError as exc:
        raise AuditInputError(f"cannot read input: {type(exc).__name__}") from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


# ----------------------------------------------------------------------------
# 1. Tokenization + conservative stemming
# ----------------------------------------------------------------------------

STOPWORDS: Set[str] = {
    "a", "an", "the", "and", "or", "but", "if", "then", "than", "that", "this",
    "these", "those", "of", "to", "in", "on", "for", "from", "by", "with",
    "without", "as", "at", "into", "its", "it", "is", "are", "was", "were",
    "be", "been", "being", "can", "cannot", "could", "may", "might", "shall",
    "should", "will", "would", "must", "do", "does", "did", "done", "not",
    "no", "every", "each", "all", "any", "some", "only", "also", "such",
    "other", "others", "their", "there", "where", "when", "which", "who",
    "whom", "while", "both", "between", "across", "within", "during", "after",
    "before", "until", "unless", "upon", "about", "above", "below", "under",
    "over", "out", "up", "down", "per", "via", "etc", "e", "g", "i", "we",
    "you", "they", "them", "he", "she", "him", "her", "his", "one", "two",
    "three", "more", "most", "less", "least", "own", "same", "so", "too",
    "very", "just", "even", "ever", "never_stop",  # sentinel, 'never' is content
    "has", "have", "having", "had", "s", "t", "re", "ve", "ll", "d", "m",
    "wherever", "whenever", "however", "therefore", "thus", "hence",
}

IRREGULAR: Dict[str, str] = {
    "analyses": "analysis", "analyzes": "analysis", "analyze": "analysis",
    "analyzed": "analysis", "analyzing": "analysis", "analyzer": "analyzer",
    "analyzers": "analyzer", "analytic": "analysis",
    "indices": "index", "matrices": "matrix", "vertices": "vertex",
    "children": "child", "people": "person", "criteria": "criterion",
    "running": "run", "ran": "run", "runs": "run",
    "given": "give", "gave": "give", "taken": "take", "took": "take",
    "written": "write", "wrote": "write", "proven": "prove", "proved": "prove",
    "built": "build", "builds": "build", "building": "build",
    "made": "make", "making": "make", "makes": "make",
    "kept": "keep", "keeps": "keep", "keeping": "keep",
    "left": "leave", "lost": "lose", "met": "meet",
    "chosen": "choose", "chose": "choose",
}

# Unicode-aware word tokens are required for lossless input handling.  The
# ASCII corpus produces the same tokens as the original expression.
_WORD_RE = re.compile(r"[^\W\d_][\w+/_.\-]*|\d+", re.UNICODE)


def _strip_edges(tok: str) -> str:
    return tok.strip(".-_/+")


def stem(word: str) -> str:
    """Conservative symmetric normalizer.

    Symmetry law: inflected and base forms of the SAME lemma must collapse to
    one key (executed/execute -> execut), while distinct lemmas stay apart.
    Verified by tools/test_stemmer.py against the full corpus vocabulary.
    """
    if not isinstance(word, str):
        raise TypeError("word must be str")
    # Match the NFKC normalization used by tokens(); NFKD here would leave
    # combining marks in stem keys and make equivalent input forms unstable.
    w = unicodedata.normalize("NFKC", word).lower()
    w = _strip_edges(w)
    if not w:
        return ""
    w = IRREGULAR.get(w, w)

    def dedouble(b: str) -> str:
        if len(b) > 2 and b[-1] == b[-2] and b[-1] not in "sz":
            return b[:-1]
        return b

    # plurals
    if len(w) > 4:
        if w.endswith("ies"):
            w = w[:-3] + "y"
        elif w.endswith("sses"):
            w = w[:-2]
    if len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us", "is", "as", "os")):
        w = w[:-1]
    # verb forms
    if len(w) > 5 and w.endswith("ing"):
        w = dedouble(w[:-3]) or w
    elif len(w) > 4 and w.endswith("ed") and not w.endswith(("eed",)):
        w = dedouble(w[:-2]) or w
    if len(w) > 5 and w.endswith("ly"):
        w = w[:-2]
    # silent-e collapse (makes execute/executed, cache/caching symmetric)
    if len(w) > 4 and w.endswith("e"):
        w = w[:-1]
    return w


def tokens(text: str) -> List[str]:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    # NFKC composes common accented input and normalizes full-width characters
    # without changing the ASCII corpus.
    normalized = unicodedata.normalize("NFKC", text)
    return [t for t in (_strip_edges(m.group(0)) for m in _WORD_RE.finditer(normalized)) if t]


STEMMED_STOPWORDS: Set[str] = set()


def _init_stopwords() -> None:
    global STEMMED_STOPWORDS
    if STEMMED_STOPWORDS:
        return
    initialized = set(STOPWORDS)
    for word in STOPWORDS:
        initialized.add(stem(word))
    # Publish one complete immutable-by-convention set; never expose a
    # partially initialized set to another thread.
    STEMMED_STOPWORDS = initialized


def content_stems(text: str) -> List[str]:
    if not STEMMED_STOPWORDS:
        _init_stopwords()
    out: List[str] = []
    for t in tokens(text):
        if t.lower() in STEMMED_STOPWORDS:
            continue
        s = stem(t)
        if not s or s in STEMMED_STOPWORDS:
            continue
        if len(s) == 1 and not s.isdigit():
            continue
        out.append(s)
        # Hyphen/slash compounds also contribute their parts.  A simple token
        # is already in ``out``; appending it again would double its multiset
        # count in the optimizer.
        parts = re.split(r"[-/+_.]", s)
        if len(parts) > 1:
            for part in parts:
                p = stem(part)
                if p and p not in STEMMED_STOPWORDS and (len(p) > 1 or p.isdigit()):
                    out.append(p)
    return out


def stem_set(text: str) -> Set[str]:
    return set(content_stems(text))


_NUMERAL_RE = re.compile(r"(?<!\w)\d+(?:\.\d+)?(?!\w)", re.UNICODE)


def find_literal(text: str, literal: str, start: int = 0):
    """Find a literal without accepting a match inside a larger word.

    The returned match retains the original offsets so ordered pipelines can
    advance past the complete preceding segment rather than reusing it.
    """
    if not isinstance(text, str) or not isinstance(literal, str):
        raise TypeError("text and literal must be strings")
    if not literal:
        raise ValueError("literal must be non-empty")
    if isinstance(start, bool) or not isinstance(start, int) or start < 0:
        raise ValueError("start must be a non-negative integer")
    # Required literals are verbatim contract tokens, not case-insensitive
    # prose matches (for example, status PASS must not be discharged by the
    # ordinary word "pass").
    pattern = re.compile(r"(?<!\w)" + re.escape(literal) + r"(?!\w)")
    return pattern.search(text, start)


def numerals(text: str) -> list[str]:
    """Return the distinct decimal numerals requiring verbatim preservation."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    return sorted(set(_NUMERAL_RE.findall(text)))


# ----------------------------------------------------------------------------
# 2. Atomization
# ----------------------------------------------------------------------------

SECTION_RE = re.compile(r"^(\d{1,2})\.\s+([A-Z][A-Z0-9 ,&/\u2194\u2192\-—]+)$")
BULLET_RE = re.compile(r"^-\s+(.*)$")
NUMITEM_RE = re.compile(r"^(\d{1,2})\.\s+(.*)$")
LABEL_RE = re.compile(r"^\*\*([A-Z][A-Z \-/]+):\*\*\s*(.*)$")
SENT_SPLIT_RE = re.compile(r"(?<=[.;])\s+(?=[A-Z\*\u2014])")


@dataclass
class Atom:
    aid: str
    section: str
    section_title: str
    kind: str            # label | directive | bullet | numitem | gate | pipeline | definition
    text: str
    weight: int
    weight_label: str
    cues: List[str] = field(default_factory=list)
    stems: List[str] = field(default_factory=list)
    anchors: List[str] = field(default_factory=list)   # compressed-line ids
    coverage: float = 0.0


WEIGHT_LABELS = {
    5: "W5/LAW-ABSOLUTE",
    4: "W4/PROHIBITION-OR-GATE",
    3: "W3/MANDATORY-BUILD",
    2: "W2/CONDITIONAL-APPLICABLE",
    1: "W1/ENUMERATED-DETAIL",
}

# Deterministic urgency cues, highest precedence first.
W5_CUES = [
    "execution law", "response law", "output contract", "hard stop",
    "do not declare", "never substitute", "cannot satisfy", "do not fabricate",
    "hard-stop", "final acceptance", "nothing conversational",
    "declare completion", "deliver functioning",
]
W4_CUES = [
    "gate:", "never", "do not", "must not", "cannot", "no unrelated",
    "no browser-key", "eliminate all", "prevent", "exclude", "reject",
    "not fabricated", "remain visible", "remain distinct", "fail verification",
    "without verification", "unless", "only",
]
W3_CUES = [
    "implement", "produce", "preserve", "execute", "maintain", "enforce",
    "establish", "generate", "validate", "resolve", "identify", "map ",
    "reconcile", "add ", "include", "measure", "treat ", "distinguish",
    "use ", "support", "ensure", "make ", "keep ", "provide", "investigate",
    "evaluate", "research", "inventory", "retain", "consolidate", "replace",
    "deliver", "integrate", "install", "configure", "mark ", "state-changing",
    "required classification", "both environments", "for every gate record",
]
W2_CUES = [
    "applicable", "where ", "when ", "if ", "wherever", "as applicable",
    "where available", "where required", "where supported", "where analyzable",
    "optional", "appropriate", "relevant", "supported",
]


def classify_weight(text: str, inherited: int = 0) -> Tuple[int, List[str]]:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if isinstance(inherited, bool) or not isinstance(inherited, int) or not 0 <= inherited <= 5:
        raise ValueError("inherited weight must be an integer from 0 through 5")
    low = " " + text.lower().strip() + " "
    cues: List[str] = []
    w = 0
    for cue in W5_CUES:
        if cue in low:
            cues.append(f"W5:{cue.strip()}")
            w = max(w, 5)
    for cue in W4_CUES:
        if cue in low:
            cues.append(f"W4:{cue.strip()}")
            w = max(w, 4)
    for cue in W3_CUES:
        if cue in low:
            cues.append(f"W3:{cue.strip()}")
            w = max(w, 3)
    for cue in W2_CUES:
        if cue in low:
            cues.append(f"W2:{cue.strip()}")
            w = max(w, min(2, w) if w else 2)
    if w == 0:
        w = 1
        cues.append("W1:default-enumeration")
    w = max(w, inherited)
    if inherited:
        cues.append(f"INHERIT:{inherited}")
    return w, cues


def atomize(src: str) -> List[Atom]:
    if not isinstance(src, str):
        raise TypeError("src must be str")
    atoms: List[Atom] = []
    section, title = "0", "PREAMBLE"
    lead_weight = 0
    counter = 0
    for raw in src.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        plain = stripped.replace("**", "").strip()

        m = NUMITEM_RE.match(plain)
        if m and len(plain) < 90 and not plain.endswith("."):
            body = m.group(2).strip()
            letters = [c for c in body if c.isalpha()]
            if letters and sum(1 for c in letters if c.isupper()) / len(letters) > 0.85:
                section, title = m.group(1), body
                lead_weight = 0
                atoms.append(_mk(section, title, "section", plain, 3,
                                 ["STRUCTURAL:section-header"], counter))
                counter += 1
                continue
        if re.match(r"^OMNI-AUDIT", plain):
            section, title = "0", "TITLE"

        kind = "directive"
        text = plain
        if plain.startswith("GATE:"):
            kind = "gate"
        elif LABEL_RE.match(stripped):
            kind = "label"
        elif BULLET_RE.match(stripped):
            kind = "bullet"
            bullet = BULLET_RE.match(stripped)
            if bullet is None:  # pragma: no cover - guarded by the condition
                raise AuditInputError("invalid bullet atom")
            text = bullet.group(1).replace("**", "").strip()
        elif NUMITEM_RE.match(plain):
            kind = "numitem"
            text = plain
        elif "→" in plain and plain.count("→") >= 2:
            kind = "pipeline"

        # lead-in weight inheritance: "Implement:", "Add applicable:", "Produce ONE ... containing:"
        if plain.endswith(":") and kind in ("directive", "label"):
            lead_weight, _ = classify_weight(plain)
            atoms.append(_mk(section, title, kind, text, lead_weight, ["LEAD-IN"], counter))
            counter += 1
            continue

        units = ([text] if kind in ("bullet", "gate", "pipeline", "label")
                 else SENT_SPLIT_RE.split(text))
        for u in units:
            u = u.strip()
            if len(u) < 3:
                continue
            inherit = lead_weight if kind in ("bullet", "numitem") else 0
            w, cues = classify_weight(u, inherit)
            atoms.append(_mk(section, title, kind, u, w, cues, counter))
            counter += 1
        if kind not in ("bullet", "numitem"):
            lead_weight = 0
    return atoms


def _mk(section, title, kind, text, w, cues, counter) -> Atom:
    return Atom(
        aid=f"A{counter:03d}.S{section}",
        section=section,
        section_title=title,
        kind=kind,
        text=text,
        weight=w,
        weight_label=WEIGHT_LABELS[w],
        cues=cues,
        stems=sorted(stem_set(text)),
    )


# ----------------------------------------------------------------------------
# 3. Equivalence LEXICON (explicit, auditable discharge of compressed forms)
#    compressed_token -> source stems it legitimately represents
# ----------------------------------------------------------------------------

LEXICON: Dict[str, List[str]] = {}


def load_lexicon(path: str) -> Dict[str, List[str]]:
    """Load and validate the explicit equivalence schema before changing state."""
    global LEXICON
    data = load_json(path)
    if not isinstance(data, dict):
        raise AuditInputError("lexicon must be a JSON object")
    for token, targets in data.items():
        if not isinstance(token, str) or not token:
            raise AuditInputError("lexicon keys must be non-empty strings")
        if not isinstance(targets, list) or not all(
            isinstance(target, str) and bool(target) for target in targets
        ):
            raise AuditInputError("lexicon values must be arrays of non-empty strings")
    # Copy both the mapping and its nested lists.  A caller must not be able
    # to contaminate the last-known-good global lexicon through a returned value.
    LEXICON = {token: list(targets) for token, targets in data.items()}
    return copy.deepcopy(LEXICON)


# ----------------------------------------------------------------------------
# 4. Coverage verification engine
# ----------------------------------------------------------------------------

@dataclass
class CoverageReport:
    source_stems: int
    compressed_stems: int
    literal_hits: int
    lexicon_hits: int
    uncovered: List[str]
    stem_coverage: float
    atom_rows: List[dict]
    weak_atoms: List[dict]
    atom_coverage_min: float
    atom_coverage_mean: float
    weight_mass_preserved: Dict[str, float]


def expand_with_lexicon(comp_stems: Set[str], lexicon: Dict[str, List[str]]) -> Tuple[Set[str], Dict[str, str]]:
    """Return (expanded stem set, discharge provenance map)."""
    if not isinstance(comp_stems, set) or not isinstance(lexicon, dict):
        raise TypeError("comp_stems must be a set and lexicon must be an object")
    expanded = set(comp_stems)
    provenance: Dict[str, str] = {}
    for token, targets in lexicon.items():
        if not isinstance(token, str):
            raise ValueError("invalid lexicon equivalence")
        # Metadata is not an equivalence rule.
        if token.startswith("_"):
            continue
        if not isinstance(targets, list) or not all(
            isinstance(target, str) and bool(target) for target in targets
        ):
            raise ValueError("invalid lexicon equivalence")
        tstem = stem(token)
        present = tstem in comp_stems or token.lower() in comp_stems
        if present:
            for tgt in targets:
                ts = stem(tgt)
                if not ts:
                    raise ValueError("lexicon target has no content stem")
                if ts not in comp_stems:
                    provenance[ts] = token
                expanded.add(ts)
    return expanded, provenance


def verify(atoms: List[Atom], compressed: str, lexicon: Dict[str, List[str]],
           comp_lines: List[Tuple[str, str]], min_atom_cov: float = 0.70,
           global_line_ids: Set[str] | None = None,
           min_local_core: float = 0.50, window: int = 3,
           line_sections: List[str] | None = None) -> CoverageReport:
    if not isinstance(compressed, str):
        raise TypeError("compressed must be str")
    if not isinstance(atoms, list) or not isinstance(comp_lines, list):
        raise TypeError("atoms and comp_lines must be lists")
    if line_sections is not None and (
        len(line_sections) != len(comp_lines)
        or not all(isinstance(section, str) for section in line_sections)
    ):
        raise ValueError("line_sections must align with comp_lines and contain strings")
    if isinstance(window, bool) or not isinstance(window, int) or window <= 0:
        raise ValueError("window must be a positive integer")
    for name, value in (("min_atom_cov", min_atom_cov), ("min_local_core", min_local_core)):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
            raise ValueError(f"{name} must be a finite number from 0 through 1")
    line_ids = set()
    for lid, text in comp_lines:
        if not isinstance(lid, str) or not isinstance(text, str) or not lid:
            raise ValueError("comp_lines entries must be non-empty (id, text) string pairs")
        if lid in line_ids:
            raise ValueError("duplicate compressed line identifier")
        line_ids.add(lid)
    if global_line_ids is not None:
        if not isinstance(global_line_ids, (set, list, tuple)) or not all(
            isinstance(lid, str) for lid in global_line_ids
        ):
            raise ValueError("global_line_ids must be a collection of strings")
        global_line_ids = set(global_line_ids)
    atom_ids = set()
    for atom in atoms:
        if not isinstance(atom, Atom):
            raise TypeError("atoms must contain Atom instances")
        if not isinstance(atom.aid, str) or not atom.aid or atom.aid in atom_ids:
            raise ValueError("atom identifiers must be non-empty and unique")
        if not isinstance(atom.section, str) or not isinstance(atom.stems, (list, tuple, set)):
            raise ValueError("atom section and stems have invalid types")
        if not all(isinstance(item, str) and item for item in atom.stems):
            raise ValueError("atom stems must be non-empty strings")
        if isinstance(atom.weight, bool) or atom.weight not in WEIGHT_LABELS:
            raise ValueError("atom weight is outside W1..W5")
        atom_ids.add(atom.aid)
    # Verification is a pure query with respect to caller-owned atoms.
    atoms = copy.deepcopy(atoms)
    comp_stems = stem_set(compressed)
    expanded, _ = expand_with_lexicon(comp_stems, lexicon)

    src_stems: Set[str] = set()
    for a in atoms:
        src_stems |= set(a.stems)

    uncovered = sorted(s for s in src_stems if s not in expanded)
    literal = sum(1 for s in src_stems if s in comp_stems)
    lexhits = sum(1 for s in src_stems if s not in comp_stems and s in expanded)

    line_expanded = []
    for lid, ltext in comp_lines:
        le, _ = expand_with_lexicon(stem_set(ltext), lexicon)
        line_expanded.append((lid, le))
    gids = global_line_ids or set()
    global_stems: Set[str] = set()
    for lid, le in line_expanded:
        if lid in gids:
            global_stems |= le

    rows, weak, covs = [], [], []
    n = len(line_expanded)
    for a in atoms:
        s = set(a.stems)
        if not s:
            # An atom with no extractable content is still an atom.  Silently
            # dropping it would let a directive disappear without a failed V2
            # gate or a missing ledger row.
            row = {
                "atom_id": a.aid, "section": a.section, "kind": a.kind,
                "weight": a.weight, "weight_label": a.weight_label,
                "coverage": 0.0, "local_core": 0.0, "global_only": 0.0,
                "hoisted": False, "doc_coverage": 0.0, "anchors": [],
                "missing_global": [], "text": a.text,
            }
            rows.append(row)
            weak.append(row)
            covs.append(0.0)
            continue
        glob_cov = len(s & expanded) / len(s)
        g_only = len(s & global_stems) / len(s)
        best_total, best_core, best_span = 0.0, 0.0, []
        allowed = None
        if line_sections is not None:
            allowed = [i for i in range(n) if line_sections[i] == a.section]
        for i in (allowed if allowed is not None else range(n)):
            acc: Set[str] = set()
            for w in range(window):
                if i + w >= n:
                    break
                if allowed is not None and (i + w) not in allowed:
                    break
                acc |= line_expanded[i + w][1]
                tot = len((s & (acc | global_stems))) / len(s)
                if tot > best_total:
                    best_total = tot
                    best_core = len(s & acc) / len(s)
                    best_span = [line_expanded[i][0], line_expanded[i + w][0]]
                elif tot == best_total and best_span:
                    core = len(s & acc) / len(s)
                    if core > best_core:
                        best_core = core
                        best_span = [line_expanded[i][0], line_expanded[i + w][0]]
            if best_total == 1.0 and best_core == 1.0:
                break
        hoisted = (g_only >= 1.0)
        if not best_span and hoisted:
            best_total, best_core = g_only, 0.0
        thresh = 0.85 if a.weight >= 4 else min_atom_cov
        ok = (best_total >= thresh) and (best_core >= min_local_core or hoisted) and not (s - expanded)
        a.anchors = best_span
        a.coverage = round(best_total, 4)
        covs.append(best_total)
        row = {"atom_id": a.aid, "section": a.section, "kind": a.kind,
               "weight": a.weight, "weight_label": a.weight_label,
               "coverage": round(best_total, 4), "local_core": round(best_core, 4),
               "global_only": round(g_only, 4), "hoisted": hoisted,
               "doc_coverage": round(glob_cov, 4), "anchors": best_span,
               "missing_global": sorted(s - expanded), "text": a.text}
        rows.append(row)
        if not ok:
            weak.append(row)

    mass: Dict[str, float] = {}
    weak_row_ids = {id(row) for row in weak}
    for w in range(1, 6):
        tier = [r for r in rows if r["weight"] == w]
        if tier:
            # Use the unrounded acceptance decision, not a rounded display
            # value, at the W3/W4 threshold boundary.
            okc = sum(1 for row in tier if id(row) not in weak_row_ids)
            mass[WEIGHT_LABELS[w]] = round(okc / len(tier), 4)
    return CoverageReport(
        source_stems=len(src_stems), compressed_stems=len(comp_stems),
        literal_hits=literal, lexicon_hits=lexhits, uncovered=uncovered,
        stem_coverage=round((literal + lexhits) / max(1, len(src_stems)), 6),
        atom_rows=rows, weak_atoms=weak,
        atom_coverage_min=round(min(covs), 4) if covs else 0.0,
        atom_coverage_mean=round(sum(covs) / len(covs), 4) if covs else 0.0,
        weight_mass_preserved=mass)


# ----------------------------------------------------------------------------
# 5. Metrics
# ----------------------------------------------------------------------------

def token_counts(text: str, *, allow_network: bool = False, encoders=None) -> Dict[str, object]:
    """Measure text without implicit network access or fabricated metrics.

    ``encoders`` is an explicit dependency-injection hook for isolated tests.
    Missing optional BPE data is reported through ``tiktoken_error`` and the
    affected numeric entries are omitted, rather than replaced by approximate
    values that could be mistaken for tiktoken measurements.
    """
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if encoders is not None and not isinstance(encoders, dict):
        raise TypeError("encoders must be a mapping")
    out: Dict[str, object] = {
        "chars": len(text), "words": len(text.split()), "lines": len(text.splitlines())
    }
    errors: Dict[str, str] = {}
    for name in ("o200k_base", "cl100k_base"):
        try:
            if encoders is not None:
                if name not in encoders:
                    raise TokenizerUnavailable(f"{name} encoder was not supplied")
                encoder = encoders[name]
            else:
                encoder = tokenizer_encoder(name, allow_network=allow_network)
            out[name] = len(encoder.encode(text))
        except TokenizerUnavailable as exc:
            errors[name] = str(exc)
        except Exception as exc:  # noqa: BLE001 - isolate optional encoder failures
            # Do not copy third-party exception text into evidence: it can
            # contain URLs, paths, credentials, or other untrusted input.
            errors[name] = type(exc).__name__
    if errors:
        out["tokenizer_status"] = "INCOMPLETE"
        out["tiktoken_error"] = errors
    else:
        out["tokenizer_status"] = "PASS"
    return out


def ratio_block(src: str, comp: str, *, allow_network: bool = False, encoders=None) -> Dict[str, object]:
    s = token_counts(src, allow_network=allow_network, encoders=encoders)
    c = token_counts(comp, allow_network=allow_network, encoders=encoders)
    r: Dict[str, object] = {}
    for k in ("chars", "words", "lines", "o200k_base", "cl100k_base"):
        source_value = s.get(k)
        compressed_value = c.get(k)
        if (
            isinstance(source_value, int) and not isinstance(source_value, bool)
            and isinstance(compressed_value, int) and not isinstance(compressed_value, bool)
            and source_value
        ):
            r[k] = {"source": source_value, "compressed": compressed_value,
                    "retained_pct": round(100 * compressed_value / source_value, 2),
                    "reduction_pct": round(100 * (1 - compressed_value / source_value), 2)}
    zero_source = [key for key in ("chars", "words", "lines", "o200k_base", "cl100k_base") if s.get(key) == 0]
    if zero_source:
        r["zero_source_metrics"] = zero_source
    if s.get("tokenizer_status") != "PASS" or c.get("tokenizer_status") != "PASS":
        r["tokenizer_status"] = "INCOMPLETE"
        r["tokenizer_errors"] = {
            "source": s.get("tiktoken_error", {}),
            "compressed": c.get("tiktoken_error", {}),
        }
    # A complete measurement retains the original numeric-only schema.
    return r


def to_jsonable(atoms: List[Atom]) -> List[dict]:
    return [asdict(a) for a in atoms]
