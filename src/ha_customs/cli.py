from __future__ import annotations

import argparse
import json
import sys

from . import release
from .diff import diff
from .gittree import GitError
from .models import Finding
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
    d = sub.add_parser("diff", help="what changed in the risk profile between two versions")
    d.add_argument("repo", help="local git repository, or OWNER/REPO on GitHub")
    d.add_argument("ref_a", help="old version (tag, branch or commit)")
    d.add_argument("ref_b", help="new version")
    d.add_argument("--json", action="store_true", help="JSON output")
    d.add_argument("--fail-above", type=int, default=None, metavar="N",
                   help="exit with code 1 if the score of what is new is above N")
    d.add_argument("--online", action="store_true",
                   help="look up pinned requirements on osv.dev (sends package names and versions only)")
    d.add_argument("--no-release", action="store_true", help="do not compare release zips with their tags")
    z = sub.add_parser("release", help="compare a release zip with its tag (zip_release repositories)")
    z.add_argument("repo", help="OWNER/REPO on GitHub")
    z.add_argument("tag")
    z.add_argument("--json", action="store_true", help="JSON output")
    z.add_argument("--fail-above", type=int, default=None, metavar="N",
                   help="exit with code 1 if the risk score is above N")
    args = parser.parse_args(argv)
    if args.cmd == "diff":
        return _diff(args)
    if args.cmd == "release":
        return _release(args)

    report = scan(args.path, online=args.online, github_repo=args.github)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"{report.target}: risk {report.score}/100 ({report.level})")
        _print_findings(report.findings)
        if report.health:
            h = report.health
            print(f"  health: last commit {str(h.get('last_commit'))[:10]}, contributors {h.get('contributors')}, "
                  f"owner since {str(h.get('owner_created'))[:10]}, HA min {h.get('ha_min')}")
        if report.hosts:
            print("  hosts named in the code: " + ", ".join(f"{h} (x{n})" for h, n in report.hosts.items()))
    if args.fail_above is not None and report.score > args.fail_above:
        return 1
    return 0


def _print_findings(findings: list[Finding]) -> None:
    for f in sorted(findings, key=lambda x: -x.severity):
        loc = f"{f.file}:{f.line}" if f.line else (f.file or "")
        print(f"  [{f.severity.name:<8}] {f.rule_id} {f.message}  {loc}")


def _release(args: argparse.Namespace) -> int:
    try:
        report = release.check(args.repo, args.tag)
    except GitError as exc:
        print(f"ha-customs: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"{report.target}: release zip vs tag, risk {report.score}/100 ({report.level})")
        _print_findings(report.findings)
    return 1 if args.fail_above is not None and report.score > args.fail_above else 0


def _diff(args: argparse.Namespace) -> int:
    try:
        report = diff(args.repo, args.ref_a, args.ref_b, online=args.online, audit_release=not args.no_release)
    except GitError as exc:
        # Not 1: a diff that could not run must not look like a verdict.
        print(f"ha-customs: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        counts = ", ".join(f"{len(v)} {k}" for k, v in report.changed_files.items())
        print(f"{report.target} {report.ref_a} -> {report.ref_b}: new risk {report.score}/100 ({report.level})")
        print(f"  whole-version score {report.score_before} -> {report.score_after}; integration files: {counts}")
        _print_findings(report.findings)
        if report.resolved:
            print(f"  {len(report.resolved)} finding(s) no longer present")
    return 1 if args.fail_above is not None and report.score > args.fail_above else 0


if __name__ == "__main__":
    sys.exit(main())
