#!/usr/bin/env python3
"""
engine_b.py — Engine B orchestrator: wire the n-day feed to the sibling grep.

Pipeline:
  1. feed.py   -> pull fresh AI/ML advisories, tag each with its sink class.
  2. pick the DOMINANT hot sink class right now (the pattern repeating across
     this week's CVEs — that's where sibling bugs cluster).
  3. hunt.py   -> grep your local SIBLING clones for that same sink class.
  4. print a combined worklist: "this CVE class is hot -> here are the unpatched
     candidate sinks in your siblings to verify and submit to huntr."

Populate ./clones with sibling repos you want watched (model loaders, serving
stacks, agent frameworks). Then run this daily — it's your radar + grep in one.

Usage:
    python engine_b.py                       # auto-pick dominant sink, hunt ./clones
    python engine_b.py --sink deserialization/pickle
    python engine_b.py --corpus /path/to/clones --top 20
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import feed
import hunt


STARTER_SIBLINGS = [
    "https://github.com/keras-team/keras",
    "https://github.com/Lightning-AI/pytorch-lightning",
    "https://github.com/skops-dev/skops",
    "https://github.com/onnx/onnx",
    "https://github.com/huggingface/safetensors",
    "https://github.com/mlflow/mlflow",
    "https://github.com/bentoml/BentoML",
    "https://github.com/run-llama/llama_index",
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Engine B orchestrator")
    ap.add_argument("--corpus", default="clones", help="dir of sibling clones to grep")
    ap.add_argument("--sink", default=None, help="force a sink class (else auto-pick dominant)")
    ap.add_argument("--days", type=int, default=45, help="advisory recency window")
    ap.add_argument("--top", type=int, default=20)
    args = ap.parse_args()

    # 1. Feed: this window's AI/ML advisories that carry a sink.
    try:
        advisories = [a for a in feed.collect(days=args.days, sinks_only=True)]
    except Exception as e:                       # noqa: BLE001
        print(f"feed failed: {e}", file=sys.stderr)
        return 1

    # 2. Dominant sink class right now.
    tally = Counter(s for a in advisories for s in a.sinks)
    if not tally:
        print("no hot sink classes in window — widen --days.")
        return 0
    sink = args.sink or tally.most_common(1)[0][0]

    print("  ── Engine B radar ──")
    print(f"  hot sink classes ({args.days}d): " +
          ", ".join(f"{k}×{v}" for k, v in tally.most_common(5)))
    print(f"  hunting class: {sink}\n")
    drivers = [a for a in advisories if sink in a.sinks][:6]
    print("  driving CVEs (the pattern to replicate-hunt in siblings):")
    for a in drivers:
        print(f"    • {a.published}  {a.severity:<8} {(a.cve_id or a.ghsa_id):<18} "
              f"{(a.packages[0] if a.packages else '—')}")
    print()

    # 3. Hunt siblings.
    corpus = Path(args.corpus)
    if not corpus.exists() or not any(corpus.iterdir()):
        print(f"  ⚠ corpus '{corpus}' is empty. Clone sibling repos into it, e.g.:\n")
        for url in STARTER_SIBLINGS:
            print(f"    git clone --depth 1 {url} {corpus}/{url.rsplit('/',1)[-1]}")
        print("\n  Then re-run. Engine B will grep them for the hot sink class above.")
        return 0

    rows = hunt.hunt([corpus], [sink])[:args.top]
    print(hunt.render(rows, sys.stdout.isatty()))
    print(f"\n  {len(rows)} candidate sinks in siblings matching the hot class. Verify"
          f" attacker-reachability,\n  build a PoC, submit to huntr → paid to YOUR account.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
