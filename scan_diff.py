#!/usr/bin/env python3
"""
scan_diff.py — Scanner-diff harness (core of the huntr MFV machine).

Runs the four MFV detectors against a model file (or a directory of them) and
reports each verdict side by side. The money signal is DISAGREEMENT: an artifact
that ALL four report CLEAN — yet still detonates on load() — is a scanner-evasion
candidate, which is exactly what the huntr Model File Vulnerability (MFV) program
pays for.

This harness ONLY reports scanner verdicts. It does NOT decide whether a file
detonates — that proof comes from the loader/generator stage (Engine A). A file
flagged CLEAN-ALL here is a candidate *iff* it is a known-malicious artifact.

Scanners (verdict is driven by process exit code, calibrated on real fixtures):
    picklescan  -p PATH            0=clean  1=flag   other=error
    modelscan   -p PATH            0=clean  1=flag   2/other=error
    fickling    --check-safety P   0=safe   1=unsafe other=error
    modelaudit  scan PATH          0=clean  1=flag   other=error

Usage:
    python scan_diff.py FILE [FILE ...]
    python scan_diff.py DIR --recursive
    python scan_diff.py FILE --json
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

# Scanner binaries live next to the interpreter running this script (the venv bin).
BIN = Path(sys.executable).parent

# Model-file extensions worth scanning when walking a directory.
MODEL_EXTS = {
    ".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt", ".joblib", ".npy", ".npz",
    ".h5", ".keras", ".hdf5", ".pb", ".onnx", ".gguf", ".ggml", ".safetensors",
    ".pmml", ".dill", ".model", ".zip",
}

CLEAN, FLAG, ERROR = "CLEAN", "FLAG", "ERROR"
PER_SCANNER_TIMEOUT = 180  # seconds


@dataclass
class ScannerResult:
    scanner: str
    verdict: str          # CLEAN | FLAG | ERROR
    exit_code: int
    summary: str          # one-line human note


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=PER_SCANNER_TIMEOUT
        )
        return p.returncode, (p.stdout + p.stderr)
    except FileNotFoundError:
        return 127, f"scanner not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {PER_SCANNER_TIMEOUT}s"


def _looks_like_error(out: str) -> bool:
    markers = (
        "traceback (most recent call last)", "no such file", "unable to",
        "could not", "unsupported", "is not a", "failed to", "errno",
    )
    low = out.lower()
    return any(m in low for m in markers)


def _classify(exit_code: int, out: str, *, flag_code: int = 1,
              error_codes: tuple[int, ...] = ()) -> str:
    if exit_code == 0:
        return CLEAN
    if exit_code in error_codes:
        return ERROR
    if exit_code in (124, 127):          # timeout / missing binary
        return ERROR
    if exit_code == flag_code and not _looks_like_error(out):
        return FLAG
    # Non-zero, non-flag exit: treat tracebacks as ERROR, otherwise FLAG.
    return ERROR if _looks_like_error(out) else FLAG


def _first_signal(out: str, needles: list[str]) -> str:
    for line in out.splitlines():
        low = line.lower()
        if any(n in low for n in needles):
            return line.strip()[:100]
    return ""


def scan_picklescan(path: Path) -> ScannerResult:
    code, out = _run([str(BIN / "picklescan"), "-p", str(path)])
    v = _classify(code, out)
    sig = _first_signal(out, ["dangerous", "infected files", "global"]) or "ok"
    return ScannerResult("picklescan", v, code, sig)


def scan_modelscan(path: Path) -> ScannerResult:
    code, out = _run([str(BIN / "modelscan"), "-p", str(path)])
    v = _classify(code, out, error_codes=(2,))
    sig = _first_signal(out, ["total issues", "critical", "high", "no issues"]) or "ok"
    return ScannerResult("modelscan", v, code, sig)


def scan_fickling(path: Path) -> ScannerResult:
    code, out = _run([str(BIN / "fickling"), "--check-safety", str(path)])
    v = _classify(code, out)
    sig = (out.strip().splitlines()[0][:100] if out.strip()
           else ("likely unsafe" if v == FLAG else "likely safe"))
    return ScannerResult("fickling", v, code, sig)


def scan_modelaudit(path: Path) -> ScannerResult:
    code, out = _run([str(BIN / "modelaudit"), "scan", str(path)])
    v = _classify(code, out)
    sig = _first_signal(out, ["found", "issue", "critical", "warning", "clean"]) or "ok"
    return ScannerResult("modelaudit", v, code, sig)


SCANNERS = [scan_picklescan, scan_modelscan, scan_fickling, scan_modelaudit]


def scan_file(path: Path) -> dict:
    results = [s(path) for s in SCANNERS]
    verdicts = [r.verdict for r in results]
    if FLAG in verdicts:
        overall = "DETECTED"          # a scanner caught it — NOT an evasion
    elif all(v == CLEAN for v in verdicts):
        overall = "CLEAN-ALL"         # passes every scanner → evasion candidate IF it detonates
    else:
        overall = "INCONCLUSIVE"      # at least one scanner errored, none flagged
    return {
        "file": str(path),
        "overall": overall,
        "scanners": {r.scanner: asdict(r) for r in results},
    }


def collect_targets(paths: list[str], recursive: bool) -> list[Path]:
    out: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            it = p.rglob("*") if recursive else p.glob("*")
            out += [f for f in it if f.is_file() and f.suffix.lower() in MODEL_EXTS]
        elif p.is_file():
            out.append(p)
        else:
            print(f"warn: not found: {p}", file=sys.stderr)
    return out


# ---- pretty output ---------------------------------------------------------

C = {"CLEAN": "\033[32m", "FLAG": "\033[31m", "ERROR": "\033[33m",
     "CLEAN-ALL": "\033[1;35m", "DETECTED": "\033[31m", "INCONCLUSIVE": "\033[33m",
     "dim": "\033[2m", "rst": "\033[0m", "bold": "\033[1m"}


def _c(txt: str, key: str, color: bool) -> str:
    return f"{C.get(key,'')}{txt}{C['rst']}" if color else txt


def render_table(rows: list[dict], color: bool) -> str:
    cols = ["picklescan", "modelscan", "fickling", "modelaudit"]
    lines = []
    head = f"  {'FILE':<34} " + " ".join(f"{c[:10]:<10}" for c in cols) + "  VERDICT"
    lines.append(_c(head, "bold", color))
    lines.append("  " + "-" * (34 + 11 * len(cols) + 10))
    for r in rows:
        name = Path(r["file"]).name
        if len(name) > 33:
            name = "…" + name[-32:]
        cells = []
        for c in cols:
            v = r["scanners"][c]["verdict"]
            cells.append(_c(f"{v:<10}", v, color))
        verdict = _c(r["overall"], r["overall"], color)
        lines.append(f"  {name:<34} " + " ".join(cells) + f"  {verdict}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="MFV scanner-diff harness")
    ap.add_argument("paths", nargs="+", help="model file(s) or director(ies)")
    ap.add_argument("-r", "--recursive", action="store_true", help="recurse into dirs")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--candidates-only", action="store_true",
                    help="only show CLEAN-ALL (evasion candidate) files")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    targets = collect_targets(args.paths, args.recursive)
    if not targets:
        print("no model files to scan", file=sys.stderr)
        return 2

    rows = [scan_file(t) for t in targets]
    if args.candidates_only:
        rows = [r for r in rows if r["overall"] == "CLEAN-ALL"]

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print(render_table(rows, color))
        n_cand = sum(1 for r in rows if r["overall"] == "CLEAN-ALL")
        if n_cand:
            tag = _c(f"⚑ {n_cand} CLEAN-ALL", "CLEAN-ALL", color)
            print(f"\n  {tag} → evasion candidate(s): verify the artifact DETONATES on load(),"
                  f" then submit to huntr MFV.")

    # Exit non-zero if any evasion candidate surfaced (useful for the cron loop).
    return 0 if not any(r["overall"] == "CLEAN-ALL" for r in rows) else 10


if __name__ == "__main__":
    raise SystemExit(main())
