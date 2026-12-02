from __future__ import annotations

import argparse
import json
import sys

from .scanner import scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ha-customs", description="Risk-score a Home Assistant custom integration.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan", help="scan a local directory")
    p.add_argument("path", help="repo root, custom_components dir, or integration dir")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--fail-above", type=int, default=None, metavar="N",
                   help="exit with code 1 if the risk score is above N")
    p.add_argument("--online", action="store_true",
                   help="look up pinned requirements on osv.dev (sends package names and versions only)")
    p.add_argument("--github", metavar="OWNER/REPO",
                   help="add project-health signals from the GitHub API (GITHUB_TOKEN raises the rate limit)")
    args = parser.parse_args(argv)

    report = scan(args.path, online=args.online, github_repo=args.github)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"{report.target}: risk {report.score}/100 ({report.level})")
        for f in sorted(report.findings, key=lambda x: -x.severity):
            loc = f"{f.file}:{f.line}" if f.line else (f.file or "")
            print(f"  [{f.severity.name:<8}] {f.rule_id} {f.message}  {loc}")
        if report.health:
            h = report.health
            print(f"  health: last commit {str(h.get('last_commit'))[:10]}, contributors {h.get('contributors')}, "
                  f"owner since {str(h.get('owner_created'))[:10]}, HA min {h.get('ha_min')}")
        if report.hosts:
            print("  hosts named in the code: " + ", ".join(f"{h} (x{n})" for h, n in report.hosts.items()))
    if args.fail_above is not None and report.score > args.fail_above:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
