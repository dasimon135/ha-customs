"""Clone the pinned calibration corpus, scan it, print findings per rule and per repo.

    python calibration/run.py [--corpus calibration/corpus.json] [--cache .cache/corpus]
                              [--json calibration/results.json] [--examples 3]

Repos are fetched at the pinned commit (shallow) and only READ: the scanner parses
sources with `ast`, it never imports or executes anything from them.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from ha_customs import scan
from ha_customs.scanner import find_integrations


def fetch(repo: str, sha: str, dest: Path) -> bool:
    if (dest / ".git").is_dir():
        return True
    dest.mkdir(parents=True, exist_ok=True)
    cmds = [
        ["git", "init", "-q"],
        ["git", "remote", "add", "origin", f"https://github.com/{repo}.git"],
        ["git", "fetch", "-q", "--depth", "1", "origin", sha],
        ["git", "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"],
    ]
    for c in cmds:
        if subprocess.run(c, cwd=dest, capture_output=True).returncode:
            return False
    return True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="calibration/corpus.json")
    ap.add_argument("--cache", default=".cache/corpus")
    ap.add_argument("--json", default=None)
    ap.add_argument("--online", action="store_true", help="also look up pinned requirements on osv.dev")
    ap.add_argument("--health", action="store_true",
                    help="add GitHub health signals (time-dependent: never part of the baseline)")
    ap.add_argument("--examples", type=int, default=3)
    args = ap.parse_args()

    if args.health and not (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")):
        # 60 unauthenticated requests an hour is not enough for 36 repos: borrow gh's token, in memory only.
        tok = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True).stdout.strip()
        if tok:
            os.environ["GITHUB_TOKEN"] = tok
    corpus = json.load(open(args.corpus, encoding="utf-8"))["repos"]
    cache = Path(args.cache)
    per_repo: dict[str, dict] = {}
    by_rule: dict[str, list[tuple[str, dict]]] = defaultdict(list)

    for entry in corpus:
        repo = entry["repo"]
        dest = cache / repo.replace("/", "__")
        if not fetch(repo, entry["sha"], dest):
            print(f"!! cannot fetch {repo}")
            continue
        report = scan(dest, online=args.online, github_repo=repo if args.health else None)
        integs = find_integrations(dest)
        n_py = sum(1 for i in integs for _ in i.rglob("*.py"))
        findings = []
        for f in report.findings:
            d = f.to_dict()
            if d["file"]:
                d["file"] = Path(d["file"]).relative_to(dest).as_posix()
            findings.append(d)
            by_rule[f.rule_id].append((repo, d))
        per_repo[repo] = {"integrations": len(integs), "py_files": n_py, "bucket": entry["bucket"], "stars": entry["stars"], "score": report.score, "hosts": report.hosts, "health": report.health,
                          "level": report.level, "findings": findings}

    # Table 1: rule x repos affected
    print("\n## Findings per rule\n")
    print("| rule | severity | findings | repos |")
    print("|---|---|---:|---:|")
    for rule, items in sorted(by_rule.items()):
        sev = Counter(d["severity"] for _, d in items).most_common(1)[0][0]
        print(f"| {rule} | {sev} | {len(items)} | {len({r for r, _ in items})}/{len(per_repo)} |")

    # Table 2: per repo
    print("\n## Score per repo\n")
    print("| repo | bucket | stars | py files | score | level | top rules |")
    print("|---|---|---:|---:|---:|---|---|")
    for repo, r in sorted(per_repo.items(), key=lambda kv: -kv[1]["score"]):
        top = ", ".join(f"{k}x{v}" for k, v in Counter(f["rule_id"] for f in r["findings"]).most_common(4))
        print(f"| {repo} | {r['bucket']} | {r['stars']} | {r['py_files']} | {r['score']} | {r['level']} | {top} |")

    # Host inventory (NET010, free): who each integration names in URL literals
    print("\n## Hosts named in code\n")
    for repo, r in sorted(per_repo.items()):
        if r["hosts"]:
            print(f"- {repo}: " + ", ".join(f"{h} x{n}" for h, n in r["hosts"].items()))

    if args.health:
        print("\n## Health\n")
        print("| repo | bucket | last commit | contributors | owner since | owner | release/tag | HA min | health findings |")
        print("|---|---|---|---:|---|---|---|---|---|")
        for repo, r in sorted(per_repo.items(), key=lambda kv: kv[1]["bucket"]):
            h = r["health"] or {}
            hf = ", ".join(f["rule_id"] + ":" + f["severity"][0] for f in r["findings"] if f["rule_id"].startswith("HEALTH"))
            print(f"| {repo} | {r['bucket']} | {str(h.get('last_commit'))[:10]} | {h.get('contributors')} | "
                  f"{str(h.get('owner_created'))[:10]} | {h.get('owner_type')} | "
                  f"{'R' if h.get('has_release') else '-'}{'T' if h.get('has_tag') else '-'} | {h.get('ha_min')} | {hf} |")

    # Examples for false-positive review
    print("\n## Examples (for false-positive review)\n")
    for rule, items in sorted(by_rule.items()):
        print(f"### {rule}")
        for repo, d in items[: args.examples]:
            print(f"- {repo} {d['file']}:{d['line']}  {d['message']}")

    if args.json:
        json.dump(per_repo, open(args.json, "w", encoding="utf-8"), indent=2)


if __name__ == "__main__":
    main()
