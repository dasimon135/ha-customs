"""Diff the two latest releases of every corpus repository: how noisy is a diff on ordinary updates?

    python calibration/diff_run.py [--json out.json]

Needs the `gh` CLI to list releases. Time-dependent, so not part of the baseline.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from ha_customs.diff import diff
from ha_customs.gittree import GitError


def latest_two(repo: str) -> list[str]:
    cmd = ["gh", "api", f"repos/{repo}/releases?per_page=2", "--jq", ".[].tag_name"]
    return subprocess.run(cmd, capture_output=True, text=True, check=False).stdout.split()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="calibration/corpus.json")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))["repos"]
    results: dict[str, dict] = {}
    by_rule: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for entry in corpus:
        repo = entry["repo"]
        tags = latest_two(repo)
        if len(tags) < 2:
            print(f"- {repo}: fewer than two releases", flush=True)
            continue
        new, old = tags
        try:
            report = diff(repo, old, new)
        except GitError as exc:
            print(f"- {repo}: {old} -> {new} failed: {exc}", flush=True)
            continue
        data = report.to_dict()
        results[repo] = data
        for f in data["findings"]:
            by_rule[f["rule_id"]].append((repo, f))
        rules = ", ".join(f"{k}x{v}" for k, v in Counter(f["rule_id"] for f in data["findings"]).most_common(6))
        files = sum(len(v) for v in report.changed_files.values())
        print(f"| {repo} | {old} -> {new} | {files} files | new {report.score} | {rules} |", flush=True)

    print(f"\n{len(results)} repositories compared\n\n| rule | findings | repos |\n|---|---:|---:|")
    for rule, items in sorted(by_rule.items()):
        print(f"| {rule} | {len(items)} | {len({r for r, _ in items})} |")
    for rule, items in sorted(by_rule.items()):
        print(f"\n### {rule}")
        for repo, f in items[:5]:
            print(f"- {repo} {f['file']}:{f['line']}  {f['message'][:140]}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
