# AI/ML Supply-Chain Security Audit — Sample Report

**Subject:** txtai (embeddings database / semantic search)
**Scope:** Archive-extraction surface (tar-slip / zip-slip, CWE-22 path traversal)
**Method:** `mlhound` — sink-grep + manual guard verification
**Snapshot:** `master` (2026 clone)
**Auditor:** Alejandro Hernández Mitre · github.com/mitre88/mlhound

> Third in the series — a **different sink class** from the pickle studies
> ([BentoML](bentoml-pickle-deserialization.md) exposed, [MLflow](mlflow-pickle-gates.md)
> gated). Model artifacts and datasets ship as `.tar`/`.zip`; extracting an
> attacker-supplied archive is a top-5 CVE source in the ML ecosystem this year
> (langroid CVE-2026-50180/50181, and the long tail of `extractall` bugs).

---

## Executive summary

`mlhound` flagged `tarfile`/`zipfile` `extractall` sinks in txtai's archive
module — the exact pattern behind years of "malicious archive writes outside the
target dir via `../`" CVEs. Reading the code, **txtai handles this class
correctly on both paths.** The report's value is showing *what a correct
extractor looks like*, so you can confirm your own has the same guards — because
most hand-rolled ones don't.

**Verdict: not exposed. This is a reference-quality implementation.**

---

## Finding — tar extraction is defense-in-depth ✅
`src/python/txtai/archive/tar.py:38`
```python
with tarfile.open(path, ...) as tar:
    # Validate paths
    for member in tar.getmembers():
        fullpath = os.path.join(path, member.name)
        # Reject paths outside base dir, and links
        if not self.validate(path, fullpath) or member.issym() or member.islnk():
            raise IOError(f"Invalid tar entry: {member.name}...")
    kwargs = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
    tar.extractall(output, **kwargs)      # <-- only after the checks above
```
Three independent defenses, any one of which stops tar-slip:
1. **Per-member path validation** — `self.validate()` uses
   `os.path.commonpath` (see `compress.py:49`) to reject any member resolving
   outside the base directory.
2. **Symlink / hardlink rejection** — blocks the link-based escape that plain
   path checks miss.
3. **`filter="data"`** — the Python 3.12+ tar extraction filter, which refuses
   absolute paths, `..` traversal, and dangerous members at the stdlib level.

This is the correct answer to a sink that is dangerous *by default* (`tarfile`
historically did **not** sanitize member names — that's why the manual loop
exists).

## Note — zip path relies on the stdlib default (acceptable)
`src/python/txtai/archive/zip.py:36` calls `zfile.extractall(output)` without the
manual loop. Unlike `tarfile`, Python's `zipfile.extractall` **already strips
`..` and absolute components** from member names, so the basic zip-slip is
covered by the stdlib. Audit note: fine as-is; if you want symmetry with the tar
path's stricter posture (e.g. also rejecting symlink entries), mirror the
validation loop. Low priority — informational, not a vulnerability.

---

## Why this matters for your stack

The finding here isn't txtai — it's the **checklist**. Every place your code
extracts a downloaded model/dataset archive should have:
- [ ] member-path validation against the target dir (`commonpath`/`realpath`), **or** `filter="data"`
- [ ] symlink/hardlink rejection
- [ ] no extraction of archives from untrusted sources into privileged paths

An audit greps every `extractall` / `unpack` / `ZipFile` in your tree and checks
each against this list. txtai passes; a surprising number of internal
"download-and-unpack-the-model" helpers do not.

## Engagement & pricing

| Package | Scope | Price |
|---|---|---|
| **Focused audit** | one repo, one sink class (archive / pickle / SSRF), report + CI gate | **$1,500** |
| **Full supply-chain audit** | all repos, all five sink classes, report + readout | **$3,000** |
| Re-audit (quarterly) | delta since last engagement | **$500** |

*Fixed-fee, payment on delivery. Runs on source you share — no production access.*

---

*Tooling: `mlhound` is open-core (MIT) — github.com/mitre88/mlhound. Three
studies, three verdicts (exposed / gated / clean). The point of the product is an
honest verdict, not a wall of scanner red.*
