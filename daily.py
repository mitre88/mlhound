#!/usr/bin/env python3
"""
daily.py — Path A: the autonomous n-day radar runner (for cron/launchd).

Once a day it:
  1. pulls AI/ML advisories published in the last N days (feed.py),
  2. picks the dominant hot sink class,
  3. greps your local sibling clones for that class (hunt.py),
  4. writes a timestamped candidate report to reports/ and prints a digest.

It does NOT triage (that needs the Claude adversarial workflow) and it never
submits anything. It surfaces fresh candidates so you can triage survivors —
the only real bounty edge left in 2026 is being first on a sibling within hours
of a fresh CVE, and this keeps that radar running without you watching it.

Exit code 10 if any candidate surfaced (so a wrapper can alert you).

Cron example (08:00 daily):
    0 8 * * * cd ~/huntr-machine && .venv/bin/python daily.py >> reports/daily.log 2>&1
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import feed
import hunt

LAB = Path(__file__).parent
REPORTS = LAB / "reports"


def main() -> int:
    ap = argparse.ArgumentParser(description="mlhound daily n-day radar")
    ap.add_argument("--days", type=int, default=3, help="advisory recency window")
    ap.add_argument("--corpus", default="clones", help="sibling clones dir")
    ap.add_argument("--top", type=int, default=25)
    args = ap.parse_args()

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    print(f"── mlhound daily radar · {stamp} (last {args.days}d) ──")

    try:
        advisories = feed.collect(days=args.days, sinks_only=True)
    except Exception as e:                       # noqa: BLE001
        print(f"feed failed: {e}", file=sys.stderr)
        return 1

    if not advisories:
        print("no fresh AI/ML advisories with a sink in window. quiet day.")
        return 0

    tally = Counter(s for a in advisories for s in a.sinks)
    print(f"fresh AI/ML CVEs: {len(advisories)} | hot sinks: " +
          ", ".join(f"{k}×{v}" for k, v in tally.most_common(5)))
    for a in advisories[:8]:
        print(f"  • {a.published} {a.severity:<8} {(a.cve_id or a.ghsa_id):<18} "
              f"{(a.packages[0] if a.packages else '—')}  [{','.join(a.sinks)}]")

    corpus = Path(args.corpus)
    if not corpus.exists() or not any(corpus.iterdir()):
        print(f"\ncorpus '{corpus}' empty — clone siblings to hunt. (see engine_b.py)")
        return 0

    # Hunt the dominant class across siblings.
    sink = tally.most_common(1)[0][0]
    rows = hunt.hunt([corpus], [sink])[:args.top]
    REPORTS.mkdir(exist_ok=True)
    out = REPORTS / f"daily_{stamp}_{sink.replace('/', '-')}.json"
    out.write_text(json.dumps({
        "date": stamp, "window_days": args.days, "hot_sink": sink,
        "driving_cves": [a.cve_id or a.ghsa_id for a in advisories if sink in a.sinks][:10],
        "candidates": [vars(r) for r in rows],
    }, indent=2))

    print(f"\nhunted '{sink}' across siblings → {len(rows)} candidates → {out.name}")
    for r in rows[:8]:
        loc = r.file.split("clones/")[-1]
        print(f"  {r.score:<5} {loc}:{r.line_no}")
    print("\nNext: triage the top candidates (adversarial workflow), verify survivors,"
          " submit to huntr.")
    return 10 if rows else 0


if __name__ == "__main__":
    raise SystemExit(main())
