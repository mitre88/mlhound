#!/usr/bin/env python3
"""
hunt.py — Engine B, half #2: the sibling sink-grep.

Given a dangerous SINK class (the one a fresh CVE just exposed in framework A —
see feed.py), grep a corpus of SIBLING code for the same source->sink pattern and
surface ranked CANDIDATE locations for human review. A candidate is NOT a vuln —
it is a place to look. You confirm attacker-reachability by hand, build a PoC,
and submit to huntr. This tool finds the haystack needles fast; your judgment
decides which are real.

Pure stdlib (uses ripgrep if available for speed, else a Python walk).

Usage:
    python hunt.py CORPUS_DIR [CORPUS_DIR ...] --sink deserialization/pickle
    python hunt.py CORPUS_DIR --sink all --top 30
    python hunt.py CORPUS_DIR --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

# Sink classes -> the actual dangerous code patterns to grep for. These mirror
# feed.py's advisory tags so a CVE class maps straight to a hunt.
SINK_PATTERNS: dict[str, list[str]] = {
    "deserialization/pickle": [
        r"\b_?c?[Pp]ickle\.loads?\s*\(",
        r"\btorch\.load\s*\(",
        r"\bjoblib\.load\s*\(",
        r"\bdill\.loads?\s*\(",
        r"\bmarshal\.loads?\s*\(",
        r"\byaml\.load\s*\((?![^)]*Safe)",          # yaml.load without SafeLoader
        r"\bnp(?:\.|umpy\.)load\s*\([^)]*allow_pickle\s*=\s*True",
        r"\bcloudpickle\.loads?\s*\(",
    ],
    "code-exec/RCE": [
        r"(?<![\w.])eval\s*\(",
        r"(?<![\w.])exec\s*\(",
        r"\bos\.system\s*\(",
        r"\bsubprocess\.(?:call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True",
        r"\b__import__\s*\(",
        r"\bimportlib\.import_module\s*\(\s*[a-zA-Z_]\w*\s*\)",   # import of a variable
    ],
    "path-traversal/zip-slip": [
        r"\.extractall\s*\(",
        r"\btarfile\.open\s*\(",
        r"\bzipfile\.ZipFile\s*\(",
        r"\bshutil\.unpack_archive\s*\(",
        r"\bos\.path\.join\s*\([^)]*(?:request|user|input|name|param)",
    ],
    "ssrf": [
        r"\brequests\.(?:get|post|put|head)\s*\(",
        r"\burllib\.request\.urlopen\s*\(",
        r"\bhttpx\.(?:get|post|stream)\s*\(",
        r"\baiohttp\.[A-Za-z]*\.?(?:get|post)\s*\(",
    ],
    "template-injection": [
        r"\bTemplate\s*\(",
        r"\brender_template_string\s*\(",
        r"from_string\s*\(",
    ],
}

# Tokens nearby that suggest the input is ATTACKER-REACHABLE (raise the score).
REACH = re.compile(
    r"\b(load|from_pretrained|download|fetch|url|uri|request|untrusted|user|input|"
    r"upload|filename|file_path|model_path|payload|remote|response|data)\b", re.I)

SINK_BASE = {
    "deserialization/pickle": 5.0, "code-exec/RCE": 5.0,
    "path-traversal/zip-slip": 3.5, "ssrf": 3.0, "template-injection": 4.0,
}


@dataclass
class Candidate:
    sink_class: str
    file: str
    line_no: int
    code: str
    reach_hits: int
    score: float


def _iter_py(corpus: list[Path]):
    # Drop noise dirs: tests/examples/docs aren't attacker-reachable production code.
    skip_parts = {".git", "__pycache__", "node_modules", ".tox", ".venv",
                  "test", "tests", "testing", "_test", "examples", "example",
                  "docs", "doc", "benchmarks", "benchmark"}
    for root in corpus:
        if root.is_file() and root.suffix == ".py":
            yield root
            continue
        for p in root.rglob("*.py"):
            rel = p.parts[len(root.parts):]
            if any(part in skip_parts for part in rel):
                continue
            if p.name.startswith("test_") or p.name.endswith("_test.py") or p.name == "conftest.py":
                continue
            yield p


def hunt(corpus: list[Path], which: list[str]) -> list[Candidate]:
    compiled = {k: [re.compile(p) for p in v]
                for k, v in SINK_PATTERNS.items() if k in which}
    out: list[Candidate] = []
    for path in _iter_py(corpus):
        try:
            lines = path.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines):
            if len(line) > 400:
                continue
            stripped = line.strip()
            if stripped.startswith(("#", '"', "'", "*", ">>>", "...")):
                continue  # comment / docstring / repr line, not live code
            for sink, regexes in compiled.items():
                if any(rx.search(line) for rx in regexes):
                    if "weights_only=True" in line.replace(" ", ""):
                        continue  # safe torch.load form — not a deserialization vuln
                    window = " ".join(lines[max(0, i - 4): i + 5])
                    reach = len(REACH.findall(window))
                    score = SINK_BASE.get(sink, 2.0) + reach * 0.8
                    out.append(Candidate(
                        sink_class=sink, file=str(path), line_no=i + 1,
                        code=line.strip()[:120], reach_hits=reach,
                        score=round(score, 1),
                    ))
                    break
    out.sort(key=lambda c: c.score, reverse=True)
    return out


C = {"deserialization/pickle": "\033[1;31m", "code-exec/RCE": "\033[1;31m",
     "path-traversal/zip-slip": "\033[33m", "ssrf": "\033[36m",
     "template-injection": "\033[35m", "rst": "\033[0m", "b": "\033[1m", "dim": "\033[2m"}


def render(rows: list[Candidate], color: bool) -> str:
    def c(t, k): return f"{C.get(k,'')}{t}{C['rst']}" if color else t
    lines = [c(f"  {'SCORE':<7}{'SINK CLASS':<26}{'REACH':<7}LOCATION", "b"), "  " + "-" * 86]
    for r in rows:
        loc = r.file.split("site-packages/")[-1]
        if len(loc) > 46:
            loc = "…" + loc[-45:]
        lines.append(f"  {r.score:<7}{c(f'{r.sink_class:<26}', r.sink_class)}"
                     f"{r.reach_hits:<7}{loc}:{r.line_no}")
        lines.append(c(f"          {r.code}", "dim"))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Engine B — sibling sink-grep")
    ap.add_argument("corpus", nargs="+", help="director(ies) of sibling code to scan")
    ap.add_argument("--sink", default="all",
                    help="sink class or 'all' (e.g. deserialization/pickle)")
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    which = list(SINK_PATTERNS) if args.sink == "all" else [args.sink]
    bad = [w for w in which if w not in SINK_PATTERNS]
    if bad:
        print(f"unknown sink class: {bad}. choices: {list(SINK_PATTERNS)}", file=sys.stderr)
        return 2

    corpus = [Path(p) for p in args.corpus]
    rows = hunt(corpus, which)[:args.top]

    if args.json:
        print(json.dumps([asdict(r) for r in rows], indent=2))
        return 0

    color = sys.stdout.isatty()
    print(render(rows, color))
    print(f"\n  {len(rows)} CANDIDATE sinks (top {args.top}). These are PLACES TO LOOK, not"
          f" vulns —\n  confirm attacker-reachability by hand, build a PoC, submit to huntr.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
