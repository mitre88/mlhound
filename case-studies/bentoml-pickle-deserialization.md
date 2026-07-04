# AI/ML Supply-Chain Security Audit — Sample Report

**Subject:** BentoML (open-source model-serving framework)
**Scope:** Model-file & inter-service deserialization attack surface (pickle / `torch.load` class)
**Method:** `mlhound` — live CVE-feed correlation + sibling sink-grep + manual reachability triage
**Snapshot:** `main` @ `73c4dbe` (2026-06-03)
**Auditor:** Alejandro Hernández Mitre · github.com/mitre88/mlhound

> This is a **sample** of the deliverable a paid engagement produces. It audits a
> public codebase to show format, depth, and specificity. A client engagement runs
> the same pipeline against your private stack + your pinned dependency versions.

---

## Executive summary

The 2026 CVE wave in the AI/ML supply chain is dominated by one root class:
**untrusted data reaching a native deserializer** (`pickle.loads`, `cloudpickle.load`,
`torch.load` without `weights_only=True`). It has produced CVSS-9–10 RCEs across
BentoML (CVE-2025-32375), MLflow, amazon-braket-sdk (CVE-2026-9291),
langgraph-checkpoint (CVE-2026-48775), skops, and smolagents this year.

Running `mlhound` against BentoML surfaced **8 pickle-class sinks**, ranked by an
attacker-reachability score (proximity to network/wire/file inputs). The top sink is
the **inter-service runner protocol**, which deserializes payloads off the wire — the
exact code path behind CVE-2025-32375. The finding here is not "pickle is used"
(it always is); it is **which of these sinks sit on an attacker-reachable path and
therefore need a network-trust boundary + a CI gate to stay closed on upgrade.**

| Severity | Count | Class |
|---|---|---|
| HIGH (wire-reachable) | 3 | inter-service `pickle.loads` on runner payloads |
| MEDIUM (file-reachable) | 4 | framework model-load via pickle/`torch.load` |
| INFO (dev/tooling) | 1 | build-time pickle cache |

---

## Findings

### H-1 — Wire-reachable `pickle.loads` in the runner serde  · score 13.8
`src/_bentoml_impl/serde.py:274`
```python
def deserialize_value(self, payload: Payload) -> t.Any:
    if "buffer-lengths" not in payload.metadata:
        return pickle.loads(b"".join(payload.data))   # <-- payload is off the wire
    ...
    return pickle.loads(main_bytes, buffers=buffers)
```
`PickleSerde` is the default serializer for BentoML's distributed runner transport.
`payload.data` originates from an inter-service HTTP call. If the runner server is
reachable by an attacker (mesh without mTLS, exposed runner port, SSRF pivot), a
crafted payload yields RCE. **This is the CVE-2025-32375 class.** Any deployment that
predates the fix, or re-exposes the runner port, reopens it.

**Remediation:** enforce mTLS/authenticated transport between API server and runners;
never bind runner ports to `0.0.0.0`; pin `bentoml` past the CVE-2025-32375 fix and
gate it in CI (see below).

### H-2 / H-3 — Runner container deserialization  · score 10.6 (×2)
`src/bentoml/_internal/runner/container.py:312` and `:416` — `pickle.loads(payload.data)`
on the runner-side container payloads. Same trust boundary as H-1.

### M-1…M-4 — Framework model loaders  · score 8.2
`frameworks/tensorflow.py:387`, `frameworks/common/jax.py:82`,
`frameworks/common/pytorch.py:172`, `runner_handle/remote.py:263`.
These deserialize **model artifacts**. Reachable when a model is loaded from an
untrusted/shared registry (the "download a model from the Hub and serve it" flow).
**Remediation:** load only signed/verified artifacts; prefer `weights_only=True` for
torch; treat the model registry as an untrusted-input boundary.

### I-1 — Build-time pickle  · score 6.6
`_internal/utils/pickle.py:70` — `torch.load(f, map_location="cpu")` in a utility
path. Lower priority; document the trust assumption.

---

## What version drift costs you

The pickle-class CVEs above were each fixed upstream, but **your exposure is a function
of the version you actually run, not the version that's patched.** A team pinning
`bentoml==1.1.x` or an unpinned transitive `torch` is exposed to a class that "has been
fixed" in a release they haven't taken. mlhound correlates the live CVE feed against
your lockfile to find exactly these gaps.

---

## Deliverables in a paid engagement

1. **This report**, against your private repos + pinned versions (not just `main`).
2. **Prioritized remediation list** — every sink ranked by real reachability in *your*
   deployment topology, not generic CVSS.
3. **A CI gate** you keep — fails the build if a pickle-class sink regresses or a
   dependency drifts behind a known CVE:
   ```yaml
   # .github/workflows/mlhound.yml
   - run: mlhound-hunt . --sink deserialization/pickle --top 20
   - run: mlhound-feed --days 7   # fails if a pinned dep is behind a fresh CVE
   ```
4. **A 30-min readout** with your engineers.

---

## Engagement & pricing

| Package | Scope | Price |
|---|---|---|
| **Focused audit** | one service / repo, pickle+model-file class, report + CI gate | **$1,500** |
| **Full supply-chain audit** | all repos, all sink classes, deployment-topology reachability, readout | **$3,000** |
| Re-audit (quarterly) | delta since last engagement | **$500** |

*Fixed-fee. Payment on delivery via Stripe invoice. No access to production required —
the audit runs on source + dependency manifests you share.*

---

*Tooling: `mlhound` is open-core (MIT) — github.com/mitre88/mlhound. The audit adds the
human triage, reachability analysis, and remediation the scanner can't do alone.*
