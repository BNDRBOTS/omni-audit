#!/usr/bin/env python3
"""
optimize.py — constraint-checked greedy compression optimizer.

Hill-climbs on token count. A move (deleting one word/punctuation occurrence)
is accepted ONLY if the full isomorphism constraint set still holds:

  C1 every source content stem remains present in the document
  C2 every directive atom keeps local-window coverage >= its tier threshold
     (W4/W5 >= 0.85, else >= 0.70) with local core >= 0.50 or global hoisting
  C3 every required literal string survives
  C4 structure survives (14 section headers, 11 gate lines, markers)
  C5 polarity/logic words are never deletable (hard protected list)

Runs repeated passes until a fixed point (no accepted move in a full pass).
Every accepted and rejected move is logged for audit.
"""
from __future__ import annotations
import argparse
import copy
import os, re, sys
from collections import Counter, defaultdict
from typing import Any, Dict, List, Set, Tuple

try:  # Support direct execution and package imports.
    from .forensic_core import (atomize, stem_set, content_stems,
                                _init_stopwords, expand_with_lexicon, find_literal, numerals)
    from ._audit_common import (
        AuditInputError, MAX_FILE_BYTES, TokenizerUnavailable, ensure_within, json_bytes, load_json,
        paths_refer_to_same_file, read_text, redact_secrets, redact_structure, tokenizer_encoder,
        write_files_atomic,
    )
except ImportError:  # pragma: no cover - direct script execution
    from forensic_core import (atomize, stem_set, content_stems,
                               _init_stopwords, expand_with_lexicon, find_literal, numerals)
    from _audit_common import (
        AuditInputError, MAX_FILE_BYTES, TokenizerUnavailable, ensure_within, json_bytes, load_json,
        paths_refer_to_same_file, read_text, redact_secrets, redact_structure, tokenizer_encoder,
        write_files_atomic,
    )

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = os.path.dirname(ROOT)
# Kept as a compatibility hook for callers that inject an encoder.  It is never
# initialized by importing this module, so import has no network side effect.
ENC = None

# ---------------------------------------------------------------- protections
OPERATOR_CHARS = set("+→|↔—/=§·•")
POLARITY = {
    "where", "when", "wherever", "whenever", "most", "least", "more", "less",
    "inside", "within", "between", "across", "per", "including", "incl",
    "safe", "unsafe", "first", "last", "own", "other", "otherwise", "via",

    "not", "no", "never", "without", "unless", "only", "cannot", "can", "must",
    "before", "after", "outside", "beyond", "non", "nothing", "none", "any",
    "all", "every", "each", "both", "and", "or", "if", "else",
    "instead", "rather", "than", "versus", "vs", "except", "but", "while",
    "independent", "independently", "separate", "separately", "same", "one",
    "single", "merely", "silently", "explicitly", "explicit", "implicit",
    "actual", "actually", "genuine", "authentic", "real", "additional",
    "additionally", "minimal", "maximally", "complete", "incomplete", "partial",
    "do", "does", "is", "are", "was", "were", "be",
}
MARKERS = {"x", "g", "a", "b", "c", "§"}
HARD_LITERALS = [
    "PASS", "FAIL", "BLOCKED", "SKIP", "INCOMPLETE", "CONFIRMED", "MATCH",
    "MISMATCH", "UNRESOLVED", "ANALYZED", "IMPLEMENTED", "VERIFIED",
    "PARTIALLY_VERIFIED", "NOT_IMPLEMENTED", "NOT_APPLICABLE", "SHA-256",
    "GitHub", "Actions", "CodeQL", "SARIF", "SBOM", "SCA", "IDOR", "a11y",
    "ZIP", "AST", "IR", "NUL", "JSON", "Markdown", "JavaScript", "TypeScript",
    "Python", "Go", "Rust", "ChatGPT", "Interpreter", "HTTP", "API", "CI",
    "ONE", "ALL", "NEVER", "THREE", "omni-audit", "seven", "28",
]
REQUIRED_LITERAL_PHRASES = [
    "CONFIRMED MATCH", "CONFIRMED MISMATCH", "NOT ANALYZED",
    "IMPLEMENTED+VERIFIED", "IMPLEMENTED+PARTIALLY_VERIFIED",
    "NOT_IMPLEMENTED", "NOT_APPLICABLE", "GitHub Actions", "Code Interpreter",
    "execution law", "response law", "output contract", "hard stop",
]
PIPELINES = [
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

TOKEN_RE = re.compile(r"\s+|[^\s]+")


class Doc:
    """Mutable token-level view of the compressed document."""

    def __init__(self, text: str):
        if not isinstance(text, str):
            raise TypeError("text must be str")
        self.lines: List[List[str]] = []
        for raw in text.split("\n"):
            self.lines.append(TOKEN_RE.findall(raw) if raw.strip() else [])
        self.raw_blank = [not bool(l) for l in self.lines]

    def render(self) -> str:
        out = []
        for toks in self.lines:
            s = "".join(toks)
            s = re.sub(r"[ \t]{2,}", " ", s)
            s = re.sub(r"\s+([,;.])", r"\1", s)
            s = re.sub(r"([,;])\1+", r"\1", s)
            s = re.sub(r"[,;]\s*([,;])", r"\1", s)
            s = re.sub(r"\s+$", "", s)
            out.append(s)
        txt = "\n".join(out)
        txt = re.sub(r"\n{3,}", "\n\n", txt)
        return txt

    def word_positions(self) -> List[Tuple[int, int, str]]:
        res = []
        for i, toks in enumerate(self.lines):
            for j, t in enumerate(toks):
                if t.strip():
                    res.append((i, j, t))
        return res


class Checker:
    """Incremental constraint checker.

    Fast path: a deletion that removes no content stem from its line cannot
    reduce any coverage, so only the literal/structure guard must re-run.
    Slow path: only atoms indexed by the removed stems are re-evaluated.
    """

    def __init__(self, src_path: str, lexicon: Dict[str, List[str]], doc: "Doc", n_global: int):
        if isinstance(n_global, bool) or not isinstance(n_global, int) or not 0 <= n_global <= len(doc.lines):
            raise ValueError("n_global is outside the document")
        source_text = read_text(src_path, max_bytes=MAX_FILE_BYTES)
        self.atoms = atomize(source_text)
        self.required_numerals = numerals(source_text)
        self.lex = lexicon
        self.atom_stems = [set(a.stems) for a in self.atoms]
        self.weights = [a.weight for a in self.atoms]
        self.required: Set[str] = set()
        for s in self.atom_stems:
            self.required |= s
        self.index: Dict[str, List[int]] = defaultdict(list)
        for k, st in enumerate(self.atom_stems):
            for s in st:
                self.index[s].append(k)
        self.doc = doc
        self.n_global = n_global
        self.rebuild()
        self.sections = self._sections()
        self.anchor: List[Tuple[int, int]] = []     # (start,end) indices into self.idx
        self.base_cov: List[float] = []
        self.base_core: List[float] = []
        self.freeze_anchors()

    def line_stems(self, line_text: str) -> Set[str]:
        e, _ = expand_with_lexicon(stem_set(line_text), self.lex)
        return e

    def line_counts(self, line_text: str) -> Counter:
        """Multiset of content stems on a line (lexicon-expanded forms count 1)."""
        c = Counter(content_stems(line_text))
        e, _ = expand_with_lexicon(set(c), self.lex)
        for x in e:
            if x not in c:
                c[x] = 1
        return c

    def rebuild(self):
        d = self.doc
        self.rendered = [("".join(t)).strip() for t in d.lines]
        self.lstems_all = [self.line_stems(r) if r else set() for r in self.rendered]
        self.lcounts_all = [self.line_counts(r) if r else Counter() for r in self.rendered]
        self.idx = [i for i, r in enumerate(self.rendered) if r]
        self.lstems = [self.lstems_all[i] for i in self.idx]
        self.lcounts = [self.lcounts_all[i] for i in self.idx]
        self.gstems = set()
        for i in self.idx:
            if i < self.n_global:
                self.gstems |= self.lstems_all[i]
        self.doc_count = Counter()
        for s in self.lstems:
            for x in s:
                self.doc_count[x] += 1
        self.sections = self._sections()

    def _sections(self) -> List[str]:
        secs, cur = [], "0"
        for i in self.idx:
            m = re.match(r"^§(\d+)\b", self.rendered[i])
            if m:
                cur = m.group(1)
            secs.append(cur)
        return secs

    def freeze_anchors(self, window: int = 1):
        """Bind every source atom to the compressed span that carries it NOW.

        The binding plus monotone non-degradation is the isomorphism contract:
        no later edit may reduce any atom's coverage at its own anchor, so
        meaning can never silently migrate to another part of the document.
        """
        self.anchor, self.base_cov, self.base_core = [], [], []
        self.anchor_mode: List[str] = []
        L, g, n = self.lstems, self.gstems, len(self.lstems)
        pre = [i for i in range(n) if self.idx[i] < self.n_global]
        for k, s in enumerate(self.atom_stems):
            if not s:
                self.anchor.append((0, 0)); self.base_cov.append(0.0)
                self.base_core.append(0.0); self.anchor_mode.append("EMPTY")
                continue
            sec = self.atoms[k].section
            cand = [i for i in range(n) if self.sections[i] == sec]
            thresh = 0.85 if self.weights[k] >= 4 else 0.70
            best = (-1.0, -1.0, 0, 0)
            for i in cand:
                acc: Set[str] = set()
                for w in range(window):
                    if i + w >= n or self.sections[i + w] != sec:
                        break
                    acc |= L[i + w]
                    core = len(s & acc) / len(s)
                    tot = len(s & (acc | g)) / len(s)
                    score = (round(tot, 6), round(core, 6))
                    if score > (round(best[0], 6), round(best[1], 6)):
                        best = (tot, core, i, i + w)
            mode = "LOCAL"
            if best[0] < thresh or best[1] < 0.50:
                # not carried in its own section -> must be hoisted into the
                # globally-binding preamble, and anchored THERE (so the
                # preamble text that discharges it is itself protected).
                bestg = (-1.0, -1.0, 0, 0)
                for i in pre:
                    acc = set()
                    for w in range(3):
                        if i + w >= n or self.idx[i + w] >= self.n_global:
                            break
                        acc |= L[i + w]
                        core = len(s & acc) / len(s)
                        tot = core
                        if (round(tot, 6), round(core, 6)) > (round(bestg[0], 6), round(bestg[1], 6)):
                            bestg = (tot, core, i, i + w)
                if bestg[0] >= best[0]:
                    best, mode = bestg, "HOISTED"
            self.anchor.append((best[2], best[3]))
            self.base_cov.append(best[0])
            self.base_core.append(best[1])
            self.anchor_mode.append(mode)
        self.base_counts: List[Counter] = []
        for k, s_ in enumerate(self.atom_stems):
            i0, i1 = self.anchor[k]
            counts: Counter[str] = Counter()
            for i in range(i0, min(i1 + 1, len(self.lcounts))):
                counts += self.lcounts[i]
            self.base_counts.append(Counter({x: counts[x] for x in s_ if counts[x] > 0}))

    def anchor_cov(self, k: int) -> Tuple[float, float]:
        s = self.atom_stems[k]
        if not s:
            return 1.0, 1.0
        i0, i1 = self.anchor[k]
        acc: Set[str] = set()
        for i in range(i0, min(i1 + 1, len(self.lstems))):
            acc |= self.lstems[i]
        core = len(s & acc) / len(s)
        tot = len(s & (acc | self.gstems)) / len(s)
        return tot, core

    def atom_ok(self, k: int, window=1) -> bool:
        if not self.atom_stems[k]:
            return False
        if os.environ.get("OMNI_ABLATION") == "1":
            return self.atom_ok_free(k, window=3)
        """Monotone rule: the multiset of this atom's stems present at its own
        anchor may never shrink. Set-coverage monotonicity is implied, and
        within-line duplicate cannibalisation becomes impossible."""
        base = self.base_counts[k]
        if not base:
            tot, core = self.anchor_cov(k)
            eps = 1e-9
            return (tot >= self.base_cov[k] - eps) and (core >= self.base_core[k] - eps)
        i0, i1 = self.anchor[k]
        acc: Counter[str] = Counter()
        for i in range(i0, min(i1 + 1, len(self.lcounts))):
            acc += self.lcounts[i]
        for x, n in base.items():
            if acc[x] < n:
                return False
        return True

    def atom_ok_free(self, k: int, window=3) -> bool:
        s = self.atom_stems[k]
        if not s:
            return True
        thresh = 0.85 if self.weights[k] >= 4 else 0.70
        g = self.gstems
        if len(s & g) / len(s) >= 1.0:
            return True
        L = self.lstems
        n = len(L)
        for i in range(n):
            acc: Set[str] = set()
            for w in range(window):
                if i + w >= n:
                    break
                acc |= L[i + w]
                inter = s & acc
                if (len(s & (inter | g)) / len(s)) >= thresh and len(inter) / len(s) >= 0.50:
                    return True
        return False

    def all_atoms_ok(self) -> bool:
        return bool(self.atoms) and all(self.atom_ok(k) for k in range(len(self.atoms)))

    _STATE_FIELDS = (
        "rendered", "lstems_all", "lcounts_all", "idx", "lstems", "lcounts",
        "gstems", "doc_count", "sections", "anchor", "base_cov", "base_core",
        "anchor_mode", "base_counts",
    )

    def _snapshot(self):
        return (
            [list(line) for line in self.doc.lines],
            list(self.doc.raw_blank),
            {name: copy.deepcopy(getattr(self, name)) for name in self._STATE_FIELDS},
        )

    def _restore(self, snapshot) -> None:
        lines, raw_blank, state = snapshot
        self.doc.lines = lines
        self.doc.raw_blank = raw_blank
        for name, value in state.items():
            setattr(self, name, value)

    def try_delete(self, i: int, j: int) -> bool:
        """Transactional deletion: every rejection/exception restores exact state."""
        snapshot = self._snapshot()
        try:
            accepted = self._try_delete_unchecked(i, j)
        except BaseException:
            self._restore(snapshot)
            raise
        if not accepted:
            self._restore(snapshot)
        return accepted

    def _try_delete_unchecked(self, i: int, j: int) -> bool:
        """Attempt deletion of token j on line i; returns True if accepted."""
        d = self.doc
        saved = d.lines[i][j]
        d.lines[i][j] = ""
        new_line = ("".join(d.lines[i])).strip()
        old_stems = self.lstems_all[i]
        new_stems = self.line_stems(new_line) if new_line else set()
        new_counts = self.line_counts(new_line) if new_line else Counter()
        old_counts = self.lcounts_all[i]
        count_changed = (new_counts != old_counts)
        removed = old_stems - new_stems
        blankness_changed = bool(new_line) != bool(self.rendered[i])
        # Anchor indices refer to nonblank lines.  Refuse a deletion that would
        # remove a line instead of leaving stale anchors behind.
        if blankness_changed:
            d.lines[i][j] = saved
            return False

        if new_stems == old_stems and not blankness_changed and not count_changed:
            if self.literals_ok():
                self.rendered[i] = new_line
                return True
            d.lines[i][j] = saved
            return False

        # slow path: apply, then validate
        prev_rendered, prev_lstems_all = self.rendered[i], self.lstems_all[i]
        prev_counts = self.lcounts_all[i]
        self.rendered[i] = new_line
        self.lstems_all[i] = new_stems
        self.lcounts_all[i] = new_counts
        if blankness_changed:
            self.rebuild_light()
        else:
            k = self.idx.index(i)
            self.lstems[k] = new_stems
            self.lcounts[k] = new_counts
            for x in removed:
                self.doc_count[x] -= 1
            for x in new_stems - old_stems:
                self.doc_count[x] += 1
            if i < self.n_global:
                self.gstems = set()
                for ii in self.idx:
                    if ii < self.n_global:
                        self.gstems |= self.lstems_all[ii]

        ok = True
        for x in removed:
            if x in self.required and self.doc_count.get(x, 0) <= 0:
                ok = False
                break
        if ok:
            affected: Set[int] = set()
            for x in set(old_counts) - set(new_counts) | {y for y in old_counts if new_counts[y] < old_counts[y]}:
                affected.update(self.index.get(x, ()))
            for x in removed:
                affected.update(self.index.get(x, ()))
            try:
                li = self.idx.index(i)
                for k, (a0, a1) in enumerate(self.anchor):
                    if a0 <= li <= a1:
                        affected.add(k)
            except ValueError:
                affected = set(range(len(self.atoms)))
            if i < self.n_global:
                affected = set(range(len(self.atoms)))
            ok = all(self.atom_ok(k) for k in affected)
        if ok:
            ok = self.literals_ok()
        if ok:
            return True
        # revert
        d.lines[i][j] = saved
        self.rendered[i] = prev_rendered
        self.lstems_all[i] = prev_lstems_all
        self.lcounts_all[i] = prev_counts
        self.rebuild()
        return False

    def rebuild_light(self):
        self.idx = [i for i, r in enumerate(self.rendered) if r]
        self.lstems = [self.lstems_all[i] for i in self.idx]
        self.lcounts = [self.lcounts_all[i] for i in self.idx]
        self.lcounts = [self.lcounts_all[i] for i in self.idx]
        self.gstems = set()
        for i in self.idx:
            if i < self.n_global:
                self.gstems |= self.lstems_all[i]
        self.doc_count = Counter()
        for s in self.lstems:
            for x in s:
                self.doc_count[x] += 1
        self.sections = self._sections()

    def literals_ok(self) -> bool:
        txt = self.doc.render()
        for lit in REQUIRED_LITERAL_PHRASES + HARD_LITERALS:
            if find_literal(txt, lit) is None:
                return False
        for value in self.required_numerals:
            if find_literal(txt, value) is None:
                return False
        for pipe in PIPELINES:
            position = 0
            for seg in pipe:
                match = find_literal(txt, seg, position)
                if match is None:
                    return False
                position = match.end()
        section_numbers = [
            int(match.group(1))
            for match in re.finditer(r"^§(\d+)(?:\s|$)", txt, re.M)
        ]
        if section_numbers != list(range(1, 15)):
            return False
        if len(re.findall(r"^G(?:\s|:)", txt, re.M)) != 11:
            return False
        return True


def _resolve_encoder(encoders=None, allow_network: bool = False):
    if encoders is not None:
        if not isinstance(encoders, dict):
            raise TypeError("encoders must be a mapping")
        encoder = encoders.get("o200k_base")
        if encoder is None:
            raise TokenizerUnavailable("o200k_base encoder was not supplied")
        return encoder
    if ENC is not None:
        return ENC
    return tokenizer_encoder("o200k_base", allow_network=allow_network)


def token_count(text: str, encoder=None) -> int:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if encoder is None:
        encoder = ENC if ENC is not None else _resolve_encoder()
    return len(encoder.encode(text))


def protected(tok: str, line_text: str) -> bool:
    if not isinstance(tok, str) or not isinstance(line_text, str):
        raise TypeError("tok and line_text must be str")
    raw = tok.strip()
    if os.environ.get("OMNI_ABLATION") == "1":
        return not raw
    w = raw.strip(".,;:|").lower()
    if not w:
        return True
    if any(ch in OPERATOR_CHARS for ch in raw):      # separators/operators
        return True
    if any(ch.isdigit() for ch in raw):              # ordinals, 28, SHA-256
        return True
    if sum(1 for ch in raw if ch.isupper()) >= 2:    # status labels/acronyms
        return True
    # GLUE-ONLY RULE: a token carrying any content stem is never deletable;
    # semantic compression is done by verified rewriting, not by deletion.
    if content_stems(raw):
        return True
    parts = set(re.split(r"[^a-z0-9]+", w)) | {w}
    for h in HARD_LITERALS:
        hl = h.lower()
        if hl in parts or (len(hl) >= 4 and hl in w):
            return True
    if w in POLARITY or w in MARKERS:
        return True
    if any(w == h.lower() or w in h.lower().split() for h in HARD_LITERALS):
        return True
    # legend + globally-binding invariant block are DECODER metadata:
    # they are what makes the compressed form self-interpreting, so no word
    # in them may be removed even when stem-redundant elsewhere.
    if line_text.startswith("key:") or line_text.startswith("global"):
        return True
    # W5 behavioural laws must read exactly; they are the response contract.
    if line_text.startswith("execution law:") or line_text.startswith("response law:"):
        return True
    if re.match(r"^§\d+(?:\s|$)", line_text):
        return True
    return False


def optimize(comp_path: str, out_path: str, max_passes: int = 8, *,
             encoders=None, allow_network: bool = False, log_path: str | None = None,
             output_root: str | None = None):
    if isinstance(max_passes, bool) or not isinstance(max_passes, int) or not 0 <= max_passes <= 64:
        raise ValueError("max_passes must be an integer from 0 through 64")
    comp_path = os.path.abspath(os.fspath(comp_path))
    out_path = os.path.abspath(os.fspath(out_path))
    if output_root is not None:
        out_path = ensure_within(out_path, output_root)
    if paths_refer_to_same_file(comp_path, out_path):
        raise AuditInputError("input and output must be different files")

    source_path = os.path.join(ROOT, "source", "SOURCE_VERBATIM.md")
    lexpath = os.path.join(ROOT, "tools", "lexicon.json")
    optimizer_log = os.path.join(ROOT, "evidence", "optimizer_log.json")
    protected_files = {
        os.path.abspath(path) for path in (
            comp_path, source_path, lexpath,
            os.path.join(HOME, "README.md"),
            os.path.join(HOME, "OMNI-AUDIT_COMPRESSED.md"),
            os.path.join(ROOT, "build", "compressed_v3.md"),
            os.path.join(ROOT, "build", "compressed_v10.md"),
        )
    }
    protected_dirs = tuple(
        os.path.abspath(path) for path in (
            os.path.join(ROOT, "source"), os.path.join(ROOT, "tools"),
            os.path.join(ROOT, "evidence"),
        )
    )

    def check_output(path, *, allow_optimizer_log: bool = False) -> None:
        filename = os.path.abspath(path)
        is_designated_log = allow_optimizer_log and filename == os.path.abspath(optimizer_log)
        if not is_designated_log and paths_refer_to_same_file(filename, optimizer_log):
            raise AuditInputError("output aliases the optimizer log")
        if any(paths_refer_to_same_file(filename, protected) for protected in protected_files):
            raise AuditInputError("output aliases a protected input or document")
        for directory in protected_dirs:
            try:
                inside = os.path.commonpath((filename, directory)) == directory
            except ValueError:
                inside = False
            if inside and not is_designated_log:
                raise AuditInputError("output is inside a protected input directory")

    check_output(out_path)
    encoder = _resolve_encoder(encoders, allow_network)
    _init_stopwords()
    lex_data = load_json(lexpath)
    if not isinstance(lex_data, dict):
        raise AuditInputError("lexicon must be a JSON object")
    lex = {k: v for k, v in lex_data.items() if not k.startswith("_")}

    text = read_text(comp_path, max_bytes=MAX_FILE_BYTES)
    doc = Doc(text)
    rendered = [("".join(token)).strip() for token in doc.lines]
    try:
        n_global = next(
            i for i, line in enumerate(rendered) if re.match(r"^§1(?:\s|$)", line)
        )
    except StopIteration:
        raise AuditInputError("compressed input has no §1 section anchor") from None
    chk = Checker(os.path.join(ROOT, "source", "SOURCE_VERBATIM.md"), lex, doc, n_global)

    missing = chk.required - set().union(*chk.lstems) if chk.lstems else chk.required
    if missing or not chk.all_atoms_ok() or not chk.literals_ok():
        print(
            "!! baseline violates constraints; refusing to optimize. missing:",
            redact_secrets(sorted(missing)[:20]),
        )
        return None

    log: Dict[str, Any] = {"accepted": [], "rejected": [], "passes": []}
    start_tokens = token_count(doc.render(), encoder)
    for pass_number in range(max_passes):
        accepted = 0
        positions = doc.word_positions()
        positions.sort(key=lambda item: -token_count(" " + item[2], encoder))
        for (i, j, token) in positions:
            if j >= len(doc.lines[i]) or doc.lines[i][j] != token:
                continue
            # Never delete the leading word of a line (clause head).
            if not any(part.strip() for part in doc.lines[i][:j]):
                continue
            line_text = "".join(doc.lines[i]).strip()
            if protected(token, line_text):
                continue
            if chk.try_delete(i, j):
                accepted += 1
                log["accepted"].append({"pass": pass_number, "line": i + 1, "token": token})
            else:
                log["rejected"].append({"pass": pass_number, "line": i + 1, "token": token})
        current = token_count(doc.render(), encoder)
        # Timings are deliberately not persisted: identical inputs must produce
        # identical logs as well as identical compressed documents.
        log["passes"].append({"pass": pass_number, "accepted": accepted, "tokens": current})
        print(f"  pass {pass_number}: accepted={accepted} tokens={current}", flush=True)
        if accepted == 0:
            break

    final = doc.render()
    if not final.endswith("\n"):
        final += "\n"
    if not chk.all_atoms_ok() or not chk.literals_ok():
        print("!! final document violates constraints; refusing to publish")
        return None
    if log_path is None:
        default_output = os.path.join(ROOT, "build", "compressed_v4_opt.md")
        log_path = (
            os.path.join(ROOT, "evidence", "optimizer_log.json")
            if out_path == default_output else out_path + ".optimizer-log.json"
        )
    log_path = os.path.abspath(os.fspath(log_path))
    if output_root is not None:
        log_path = ensure_within(log_path, output_root)
    if paths_refer_to_same_file(comp_path, log_path) or paths_refer_to_same_file(out_path, log_path):
        raise AuditInputError("log and document outputs must be different files")
    check_output(log_path, allow_optimizer_log=True)
    log["start_tokens"] = start_tokens
    log["final_tokens"] = token_count(final, encoder)
    log["rejected_count"] = len(log["rejected"])
    log["rejected"] = log["rejected"][:500]
    write_files_atomic({
        out_path: final.encode("utf-8"), log_path: json_bytes(redact_structure(log)),
    }, root=output_root)
    print(f"optimizer: {start_tokens} -> {log['final_tokens']} tokens, "
          f"{len(log['accepted'])} deletions accepted, {log['rejected_count']} rejected")
    return out_path


def cli(argv=None) -> int:
    default_source = os.path.join(ROOT, "build", "compressed_v3.md")
    if not os.path.exists(default_source):
        default_source = os.path.join(HOME, "OMNI-AUDIT_COMPRESSED.md")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", nargs="?", default=default_source)
    parser.add_argument("dst", nargs="?", default=os.path.join(ROOT, "build", "compressed_v4_opt.md"))
    parser.add_argument("--log", dest="log_path")
    parser.add_argument("--output-root", default=HOME)
    parser.add_argument("--allow-tiktoken-network", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = optimize(
            args.src, args.dst, encoders=None,
            allow_network=args.allow_tiktoken_network, log_path=args.log_path,
            output_root=args.output_root,
        )
    except (AuditInputError, OSError, TypeError, ValueError, TokenizerUnavailable) as exc:
        print(f"optimizer blocked: {type(exc).__name__}")
        return 2
    return 0 if result is not None else 1


if __name__ == "__main__":
    sys.exit(cli())
