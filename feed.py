#!/usr/bin/env python3
"""
feed.py — Engine B, half #1: the AI/ML n-day feed.

Pulls reviewed security advisories for the pip ecosystem from the GitHub
Advisory Database (no auth needed), keeps the ones that hit AI/ML packages (or
read AI/ML in their text), and tags each with the dangerous SINK class it
smells like (deserialization, RCE, SSRF, path traversal, ...). The output is a
ranked worklist: the freshest, highest-severity, juiciest-sink advisories — the
exact CVEs whose pattern you then hunt in unpatched SIBLING repos (half #2).

Why this is the realistic engine: when a CVE drops in framework A, the same
source->sink class usually lives unpatched in siblings B/C/D. Being first to
file on the sibling beats the slop crowd (Langflow CVE-2026-33017 was exploited
~20h after its advisory). The feed is your early-warning radar.

Pure stdlib. Usage:
    python feed.py                 # ranked table of recent AI/ML advisories
    python feed.py --json
    python feed.py --days 30       # only advisories published in last N days
    python feed.py --sinks-only    # only advisories with a juicy sink tag
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone

API = ("https://api.github.com/advisories"
       "?ecosystem=pip&type=reviewed&per_page=100&sort=published&direction=desc")

# AI/ML pip packages worth watching (lowercase, substring match on package name).
AIML_PACKAGES = {
    "langchain", "langchain-core", "langchain-community", "langchain-experimental",
    "langflow", "llama-index", "llama-cpp-python", "llamaindex", "mlflow", "gradio",
    "transformers", "diffusers", "datasets", "huggingface-hub", "accelerate",
    "ray", "bentoml", "kserve", "kubeflow", "keras", "tensorflow", "torch",
    "pytorch-lightning", "vllm", "text-generation", "fastchat", "deepspeed",
    "onnx", "onnxruntime", "nemo-toolkit", "paddlepaddle", "paddleocr", "autogluon",
    "h2o", "sagemaker", "comfyui", "ultralytics", "open-webui", "litellm",
    "llama-stack", "haystack-ai", "guardrails-ai", "dspy", "crewai", "autogen",
    "pyautogen", "semantic-kernel", "mcp", "fastmcp", "modelscope", "timm",
    "sentence-transformers", "torchserve", "triton", "nemoguardrails", "ragflow",
    "flowise", "privategpt", "localai", "invokeai", "anythingllm", "dify",
}

# Text signals that an advisory is AI/ML even if the package isn't in the set.
AIML_TEXT = re.compile(
    r"\b(machine learning|ml model|model file|llm|large language model|inference|"
    r"agent|prompt|embedding|neural|deserializ|safetensors|gguf|pickle|checkpoint|"
    r"hugging\s?face|notebook|jupyter|fine-?tun|rag\b|vector store)\b", re.I)

# Dangerous sink classes -> regexes. Tagging tells you what to grep for in siblings.
SINKS: dict[str, re.Pattern] = {
    "deserialization/pickle": re.compile(
        r"\b(pickle|cpickle|__reduce__|unpickl|deserializ|joblib|dill|marshal|"
        r"torch\.load|yaml\.load|cloudpickle)\b", re.I),
    "code-exec/RCE": re.compile(
        r"\b(remote code execution|arbitrary code|rce\b|eval\(|exec\(|os\.system|"
        r"subprocess|importlib|__import__|code injection|command injection)\b", re.I),
    "path-traversal/zip-slip": re.compile(
        r"\b(path traversal|directory traversal|zip slip|zip-slip|tarfile|extractall|"
        r"arbitrary file (write|read)|\.\./|symlink)\b", re.I),
    "ssrf": re.compile(r"\b(ssrf|server-side request forgery|fetch.{0,15}url|"
                       r"internal (service|endpoint)|metadata service|imds)\b", re.I),
    "template-injection": re.compile(r"\b(template injection|jinja2?|ssti|sandbox escape)\b", re.I),
    "auth/access": re.compile(r"\b(authentication bypass|authoriz|missing auth|idor|"
                              r"access control|privilege escalation)\b", re.I),
}

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1}


@dataclass
class Advisory:
    ghsa_id: str
    cve_id: str | None
    severity: str
    packages: list[str]
    sinks: list[str]
    summary: str
    published: str
    url: str
    score: float = 0.0
    age_days: int = field(default=0)


def _fetch() -> list[dict]:
    req = urllib.request.Request(API, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "huntr-machine-feed/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def _packages(adv: dict) -> list[str]:
    out = []
    for v in adv.get("vulnerabilities") or []:
        pkg = ((v or {}).get("package") or {}).get("name")
        if pkg:
            out.append(pkg)
    return out


def _is_aiml(pkgs: list[str], text: str) -> bool:
    for p in pkgs:
        pl = p.lower()
        if any(w in pl for w in AIML_PACKAGES):
            return True
    return bool(AIML_TEXT.search(text))


def _sinks(text: str) -> list[str]:
    return [name for name, rx in SINKS.items() if rx.search(text)]


def _age_days(published: str) -> int:
    try:
        dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
        return max(0, (datetime.now(timezone.utc) - dt).days)
    except Exception:
        return 9999


def collect(days: int | None, sinks_only: bool) -> list[Advisory]:
    out: list[Advisory] = []
    for adv in _fetch():
        pkgs = _packages(adv)
        text = f"{adv.get('summary','')} {adv.get('description','')}"
        if not _is_aiml(pkgs, text):
            continue
        age = _age_days(adv.get("published_at", ""))
        if days is not None and age > days:
            continue
        sinks = _sinks(text)
        if sinks_only and not sinks:
            continue
        sev = (adv.get("severity") or "unknown").lower()
        # score: severity + sink richness + recency boost
        score = SEV_RANK.get(sev, 0) * 2 + len(sinks) * 1.5 + max(0, 30 - age) / 10
        out.append(Advisory(
            ghsa_id=adv.get("ghsa_id", "?"),
            cve_id=adv.get("cve_id"),
            severity=sev,
            packages=pkgs[:4],
            sinks=sinks,
            summary=(adv.get("summary") or "").strip()[:90],
            published=(adv.get("published_at") or "")[:10],
            url=adv.get("html_url", ""),
            score=round(score, 2),
            age_days=age,
        ))
    out.sort(key=lambda a: a.score, reverse=True)
    return out


C = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
     "moderate": "\033[33m", "low": "\033[2m", "rst": "\033[0m", "b": "\033[1m",
     "sink": "\033[1;35m", "dim": "\033[2m"}


def render(rows: list[Advisory], color: bool) -> str:
    def c(t, k): return f"{C.get(k,'')}{t}{C['rst']}" if color else t
    lines = [c(f"  {'PUBLISHED':<11}{'SEV':<10}{'PACKAGE':<22}{'ID':<18}SINKS / summary", "b"),
             "  " + "-" * 92]
    for a in rows:
        sev = c(f"{a.severity:<10}", a.severity)
        pkg = (a.packages[0] if a.packages else "—")[:21]
        ident = (a.cve_id or a.ghsa_id)[:17]
        sinks = c(",".join(a.sinks), "sink") if a.sinks else c("—", "dim")
        lines.append(f"  {a.published:<11}{sev}{pkg:<22}{ident:<18}{sinks}")
        lines.append(c(f"               └ {a.summary}", "dim"))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Engine B — AI/ML n-day feed")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--days", type=int, default=None, help="only last N days")
    ap.add_argument("--sinks-only", action="store_true", help="only advisories with a sink tag")
    ap.add_argument("--top", type=int, default=25)
    args = ap.parse_args()

    try:
        rows = collect(args.days, args.sinks_only)
    except Exception as e:                       # noqa: BLE001
        print(f"feed fetch failed: {e}", file=sys.stderr)
        return 1
    rows = rows[:args.top]

    if args.json:
        print(json.dumps([asdict(r) for r in rows], indent=2))
        return 0

    color = sys.stdout.isatty()
    print(render(rows, color))
    n_sink = sum(1 for r in rows if r.sinks)
    print(f"\n  {len(rows)} AI/ML advisories | {n_sink} carry a hot sink (your sibling-hunt"
          f" targets). Pick one → grep its sink class in unpatched sibling repos (half #2).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
