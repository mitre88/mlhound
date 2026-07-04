# huntr-machine

An AI/ML-security candidate-generation pipeline for the [huntr](https://huntr.com)
bug-bounty program. It does the grunt work — scanning, generating, and triaging
candidate vulnerabilities — and leaves the high-value judgment (verify + submit)
to a human. It is an **accelerator and slop-filter, not a money printer**: every
candidate it surfaces still needs human verification and authorized coordinated
disclosure via huntr.

## Honest expectations

- "Pay-per-PR / passive bug bounty" does not exist in 2026 — the market is
  flooded with AI slop and platforms reject unverified submissions.
- This machine's real value: (1) it finds candidates at scale, and (2) its
  **adversarial triage filters out known-CVE duplicates** before you waste a
  submission (which would be an instant rejection + reputation hit).
- Popular repos (mlflow, bentoml, llama_index) are **mined clean** — every hit
  there is already a published CVE. The edge is **freshness (n-day)** and the
  **long tail** (small/new projects).

## The two engines

### Model-file scanner — `scan_diff.py`
Run the four leading model scanners (picklescan / modelscan / fickling /
modelaudit) in **diff mode** against a model file: a verdict only matters when
the scanners disagree. Drop it into CI to gate untrusted model artifacts before
they are loaded.

```bash
mlhound-scan path/to/model.pkl              # CLEAN / FLAG / ERROR per scanner
mlhound-scan models/ --recursive --json
```

> Offensive model-file artifact research (crafting scanner-evasion test cases)
> is intentionally kept out of this package and run locally only.

### Engine B — n-day → sibling hunter (the realistic engine)
When a CVE drops in framework A, the same source→sink class usually lives
unpatched in sibling B/C/D. Be first to file on the sibling.

| file | role |
|------|------|
| `feed.py` | pull fresh AI/ML advisories from the GitHub Advisory DB, tag each with its sink class |
| `hunt.py` | grep sibling clones for a sink class; rank by attacker-reachability heuristics |
| `engine_b.py` | orchestrate: feed → dominant hot sink → grep `clones/` → worklist |

The candidate list then goes through an **adversarial triage** (a Workflow):
each candidate is checked for real attacker-reachability + existing CVE, then a
second agent tries to refute it. Only survivors are worth a PoC.

## Setup

```bash
uv venv --python 3.12 .venv          # modelscan needs <3.13
uv pip install --python .venv/bin/python -r requirements.txt
```

## Daily workflow

```bash
# 1. radar: what AI/ML CVE classes are hot right now?
.venv/bin/python feed.py --days 7

# 2. clone the siblings you want watched into ./clones, then hunt the hot class
.venv/bin/python engine_b.py --sink deserialization/pickle --corpus clones

# 3. triage the top candidates (adversarial) -> shortlist
# 4. [HUMAN] verify reachability + build PoC on survivors
# 5. submit to huntr -> paid via Stripe Connect to your account
```

## Payout chain (Mexico)

huntr → Stripe Connect (→ your CLABE) · W-8BEN (kills US 30% withholding) ·
RESICO at SAT (1–2.5% ISR) · Wise/Bitso for FX. Accounts: huntr.com (GitHub
OAuth) + a public HuggingFace repo (required to host MFV PoCs).

## Case studies

Real audits run with this tooling against public AI/ML projects — the format a paid
engagement delivers:

- [BentoML — pickle-class deserialization surface](case-studies/bentoml-pickle-deserialization.md)
  (8 sinks ranked by wire-reachability; top hit is the CVE-2025-32375 runner class)
- [MLflow — the same sinks, after remediation](case-studies/mlflow-pickle-gates.md)
  (shows what "good" looks like: pickle sinks gated by opt-in checks; the risk is
  version + config drift, not the code — the buyer learns which side they're on)
- [txtai — archive extraction (tar/zip-slip) done right](case-studies/txtai-archive-extraction.md)
  (a different sink class; a reference-quality extractor + the checklist to audit
  your own download-and-unpack helpers against)

Three studies, three honest verdicts — exposed / gated / clean. The product is an
honest verdict, not a wall of scanner red.

Need this against your own stack + pinned dependency versions? Fixed-fee audit — open an issue.

## Guardrails

Authorized security research only. Payloads are benign sentinels (no network,
no destruction). Never publish or exploit live systems — all real findings go
through huntr's coordinated disclosure. Candidates are *places to look*, not
confirmed vulnerabilities.
