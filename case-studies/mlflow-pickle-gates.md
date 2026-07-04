# AI/ML Supply-Chain Security Audit — Sample Report

**Subject:** MLflow (open-source ML lifecycle platform)
**Scope:** Model-file deserialization surface (pickle / `torch.load` / `cloudpickle`)
**Method:** `mlhound` — sink-grep + manual gate/reachability triage
**Snapshot:** `main` @ `df0bcff` (2026-06-26)
**Auditor:** Alejandro Hernández Mitre · github.com/mitre88/mlhound

> Companion to the [BentoML case study](bentoml-pickle-deserialization.md). BentoML
> shows an **exposed** wire-reachable sink. MLflow shows the same sink class **after
> remediation** — the useful contrast for a buyer: *which one is your stack?*

---

## Executive summary

MLflow loads models through the same native deserializers behind the 2025–2026
CVE wave (`torch.load`, `cloudpickle.load`). Running `mlhound` surfaces those
sinks — but reading the surrounding code shows MLflow has **already hardened
them behind explicit opt-in gates.** The finding is therefore *not* "MLflow is
vulnerable." It is: **the protection is a gate, and a gate only protects you if
(a) you run a version that has it and (b) nobody flipped the flag on.** That is
exactly what version drift and config drift quietly break — and exactly what an
audit is for.

This is what "good" looks like, and why a scanner alone is not enough: a naive
scanner flags these lines as HIGH and cries wolf. The value is the human read
that says "gated — verify the gate, not the sink."

---

## Findings

### Pattern A — `torch.load` guarded by a pickle check  · gated ✅
`mlflow/pytorch/__init__.py:726` & `:731`
```python
else:
    _load_by_pickle_check(False)          # <-- explicit guard before the sink
    pytorch_model = torch.load(model_path, **kwargs)
```
The `torch.load` call (which unpickles by default) is preceded by
`_load_by_pickle_check(...)`. The sink is real but **gated**. Audit actions:
1. Confirm your pinned MLflow version actually contains `_load_by_pickle_check`
   (older versions in the CVE window did not).
2. Confirm the model registry feeding `model_path` is a trusted boundary.
3. Prefer the `torch.export` path (line 723) for exported models — it avoids the
   unpickle entirely.

### Pattern B — `cloudpickle.load` behind an env opt-in  · gated ✅
`mlflow/dspy/load.py:79`
```python
# raises unless MLFLOW_ALLOW_PICKLE_DESERIALIZATION == 'true'
if model_path.endswith(".pkl"):
    with open(os.path.join(local_model_path, model_path), "rb") as f:
        loaded_wrapper = cloudpickle.load(f)     # <-- only reached after opt-in
```
`cloudpickle.load` is only reached if an operator has set
`MLFLOW_ALLOW_PICKLE_DESERIALIZATION=true`. The safe default is to refuse and
tell you to re-save with `use_dspy_model_save=True`. **Audit action: grep your
deployment env/manifests for that flag.** If it's set globally "to make loading
work," the gate is disabled and you're back to the CVE class.

### The real risk here is drift, not code
- **Version drift:** a lockfile pinned before these gates landed is exposed even
  though `main` is fixed.
- **Config drift:** `MLFLOW_ALLOW_PICKLE_DESERIALIZATION=true` set once in a
  Helm values file silently re-opens the hole for every model load.

`mlhound` correlates your pinned version + your env against the gate's presence,
so you learn which side of the line you're actually on in production.

---

## What a paid engagement delivers here

1. Version-gate verification — for every pickle-class sink in your dependency
   tree, does your *pinned* version carry the guard, or predate it?
2. Config-drift scan — env/Helm/Terraform grep for the flags that disable gates
   (`MLFLOW_ALLOW_PICKLE_DESERIALIZATION`, `weights_only=False`, etc.).
3. Trust-boundary map — which model registries feed these loaders, and are they
   authenticated.
4. A CI gate that fails the build if a gate-disabling flag or a pre-gate version
   reappears.

## Engagement & pricing

| Package | Scope | Price |
|---|---|---|
| **Focused audit** | one service/repo, pickle+model-file class, report + CI gate | **$1,500** |
| **Full supply-chain audit** | all repos, all sink classes, version+config drift, readout | **$3,000** |
| Re-audit (quarterly) | delta since last engagement | **$500** |

*Fixed-fee, payment on delivery. Runs on source + dependency manifests you share
— no production access required.*

---

*Tooling: `mlhound` is open-core (MIT) — github.com/mitre88/mlhound. Note how this
report **downgrades** two scanner-flagged HIGHs to "gated" — that human triage,
not the raw scan, is the product.*
