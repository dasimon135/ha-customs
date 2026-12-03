"""Compare the latest release zip with its tag for every corpus repository that installs from one.

    python calibration/release_run.py [--json out.json]

Needs the `gh` CLI (release list, and its token in memory for the API limit). Time-dependent.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from ha_customs import release
from ha_customs.gittree import GitError


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=False).stdout.strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="calibration/corpus.json")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    if not os.environ.get("GITHUB_TOKEN") and (token := gh("auth", "token")):
        os.environ["GITHUB_TOKEN"] = token

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))["repos"]
    results: dict[str, dict] = {}
    by_rule: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for entry in corpus:
        repo = entry["repo"]
        tag = gh("api", f"repos/{repo}/releases?per_page=1", "--jq", ".[0].tag_name")
        if not tag:
            continue
        try:
            report = release.check(repo, tag)
        except GitError as exc:
            print(f"- {repo} {tag} failed: {exc}", flush=True)
            continue
        data = report.to_dict()
        if any(f["rule_id"] == "ZIP007" for f in data["findings"]):
            continue  # installs from the tag
        results[repo] = data
        for f in data["findings"]:
            by_rule[f["rule_id"]].append((repo, f))
        rules = ", ".join(f"{k}x{v}" for k, v in Counter(f["rule_id"] for f in data["findings"]).most_common(6))
        print(f"| {repo} | {tag} | score {report.score} | {rules or 'identical'} |", flush=True)

    print(f"\n{len(results)} release zips compared")
    for rule, items in sorted(by_rule.items()):
        print(f"\n### {rule}: {len(items)} in {len({r for r, _ in items})} repos")
        for repo, f in items[:8]:
            print(f"- {repo} [{f['severity']}] {f['file']}  {f['message'][:130]}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
