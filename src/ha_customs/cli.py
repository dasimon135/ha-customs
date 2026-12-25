from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path

from . import llm, llm_anthropic, markdown, release
from .capabilities import DESCRIPTIONS
from .coverage import gaps
from .diff import diff
from .gittree import GitError
from .models import Finding, Report
from .scanner import scan

ONLINE_DIFF_HELP = ("look up pinned requirements on osv.dev, and on pypi.org the age of the packages the new "
                    "version adds (sends package names and versions only)")


def main(argv: list[str] | None = None) -> int:
    """Exit 0 at or below the threshold, 1 above it, 2 when no verdict could be reached."""
    try:
        return _run(argv)
    except Exception as exc:  # noqa: BLE001 - see below
        # Python exits 1 on an uncaught exception, which is the code for "above the threshold".
        traceback.print_exc()
        print(f"ha-customs: unexpected error, {exc.__class__.__name__}: {exc}. The audit did not complete: "
              "this is not a verdict.", file=sys.stderr)
        return 2


def _run(argv: list[str] | None) -> int:
    parser = argparse.ArgumentParser(prog="ha-customs", description="Risk-score a Home Assistant custom integration.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan", help="scan a local directory")
    p.add_argument("path", help="repo root, custom_components dir, or integration dir")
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
    d.add_argument("--fail-above", type=int, default=None, metavar="N",
                   help="exit with code 1 if the score of what is new is above N")
    d.add_argument("--online", action="store_true",
                   help=ONLINE_DIFF_HELP)
    d.add_argument("--no-release", action="store_true", help="do not compare release zips with their tags")
    u = sub.add_parser("update", help="what changes for users updating to a release (diff from the previous one)")
    u.add_argument("repo", help="OWNER/REPO on GitHub")
    u.add_argument("tag", help="the new release")
    u.add_argument("--previous", metavar="REF",
                   help="compare with this ref instead of the previous release found on GitHub")
    u.add_argument("--fail-above", type=int, default=None, metavar="N",
                   help="exit with code 1 if the score of what is new is above N")
    u.add_argument("--online", action="store_true",
                   help=ONLINE_DIFF_HELP)
    z = sub.add_parser("release", help="compare a release zip with its tag (zip_release repositories)")
    z.add_argument("repo", help="OWNER/REPO on GitHub")
    z.add_argument("tag")
    z.add_argument("--fail-above", type=int, default=None, metavar="N",
                   help="exit with code 1 if the risk score is above N")
    for command in (p, d, u, z):
        command.add_argument("--save-json", metavar="PATH", help="also write the JSON report to PATH")
        out = command.add_mutually_exclusive_group()
        out.add_argument("--format", choices=("text", "json", "markdown"), default="text",
                         help="json follows report.schema.json (versioned); markdown is for people")
        out.add_argument("--json", dest="format", action="store_const", const="json", help="same as --format json")
    for command in (p, d, u):
        command.add_argument("--llm", action="store_true",
                             help="also ask a language model to read the code (sends it to the provider; off by default)")
        command.add_argument("--dry-run", action="store_true",
                             help="with --llm: show what would be sent and the estimated cost, send nothing")
        command.add_argument("--llm-model", default=llm_anthropic.DEFAULT_MODEL)
        command.add_argument("--llm-max-chars", type=int, default=llm.DEFAULT_MAX_CHARS, metavar="N",
                             help="upper bound on the code sent")
        command.add_argument("--no-llm-cache", action="store_true", help="ask again even if the same input was seen")
    args = parser.parse_args(argv)
    if getattr(args, "dry_run", False) and not args.llm:
        parser.error("--dry-run only makes sense with --llm")
    if args.cmd == "update":
        return _update(args)
    if args.cmd == "diff":
        return _diff(args)
    if args.cmd == "release":
        return _release(args)

    report = scan(args.path, online=args.online, github_repo=args.github)
    if reviewer := _reviewer(args):
        reviewer.review(report, *llm.scan_documents(Path(args.path), report.findings))
    if not _emitted(report, args.format, args.save_json):
        print(f"{report.target}: risk {report.score}/100 ({report.level})")
        _print_findings(report.findings)
        if report.health:
            h = report.health
            print(f"  health: last commit {str(h.get('last_commit'))[:10]}, contributors {h.get('contributors')}, "
                  f"owner since {str(h.get('owner_created'))[:10]}, HA min {h.get('ha_min')}")
        if report.hosts:
            print("  hosts named in the code: " + ", ".join(f"{h} (x{n})" for h, n in report.hosts.items()))
        if report.capabilities:
            print("  capabilities: " + ", ".join(report.capabilities))
        _print_coverage(report)
        _print_llm(report)
    if args.fail_above is not None and report.score > args.fail_above:
        return 1
    return 0


def _emitted(report: Report, fmt: str, save_json: str | None = None) -> bool:
    """Print the machine or Markdown form; False means the caller prints the text form."""
    if save_json:
        Path(save_json).write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    if fmt == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif fmt == "markdown":
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")  # a redirected Windows console would pick cp1252
        print(markdown.render(report))
    return fmt != "text"


def _print_findings(findings: list[Finding]) -> None:
    for f in sorted(findings, key=lambda x: -x.severity):
        loc = f"{f.file}:{f.line}" if f.line else (f.file or "")
        # Messages quote the audited code: no escape sequence of its reaches the terminal.
        print(f"  [{f.severity.name:<8}] {f.rule_id} {llm.clean(f.message, 500)}  {llm.clean(loc)}")


def _print_coverage(report: Report) -> None:
    if found := gaps(report.coverage):
        print("  coverage: " + "; ".join(found))
        if report.coverage["not_read"]:
            print("  not read: " + ", ".join(llm.clean(p) for p in report.coverage["not_read"][:20]))


def _reviewer(args: argparse.Namespace) -> llm.Reviewer | None:
    if not args.llm:
        return None
    return llm.Reviewer(
        llm_anthropic.AnthropicClient(args.llm_model),
        max_chars=args.llm_max_chars,
        cache_dir=None if args.no_llm_cache else llm.default_cache_dir(),
        dry_run=args.dry_run,
        announce=lambda text: print(text, file=sys.stderr, flush=True),  # stderr: --json stays clean
    )


def _print_llm(report: Report) -> None:
    result = report.llm
    if result is None:
        return
    print(f"LLM review (probabilistic; a complement, not part of the score above): {result.status}")
    if result.status != "reviewed":
        return
    cached = ", from cache" if result.cached else ""
    print(f"  {result.served_model}, prompt v{result.prompt_version}{cached}; model score {result.score}/100, "
          f"{len(result.findings)} finding(s), {len(result.rejected)} discarded as unverifiable")
    for f in sorted(result.findings, key=lambda x: -x.severity):
        print(f"  [{f.severity.name:<8}] {f.rule_id} (llm, {f.confidence} confidence) {f.message}  {llm.clean(f.file or '')}:{f.line}")
        print(f"             > {f.snippet}")


def _release(args: argparse.Namespace) -> int:
    try:
        report = release.check(args.repo, args.tag)
    except GitError as exc:
        print(f"ha-customs: {exc}", file=sys.stderr)
        return 2
    if not _emitted(report, args.format, args.save_json):
        print(f"{report.target}: release zip vs tag, risk {report.score}/100 ({report.level})")
        _print_findings(report.findings)
    return 1 if args.fail_above is not None and report.score > args.fail_above else 0


def _update(args: argparse.Namespace) -> int:
    if args.previous is None:
        try:
            args.previous = release.previous(args.repo, args.tag)
        except (OSError, ValueError) as exc:
            print(f"ha-customs: {exc}", file=sys.stderr)
            return 2
    args.ref_a, args.ref_b, args.no_release = args.previous, args.tag, False
    return _diff(args)


def _diff(args: argparse.Namespace) -> int:
    try:
        report = diff(args.repo, args.ref_a, args.ref_b, online=args.online, audit_release=not args.no_release,
                      reviewer=_reviewer(args))
    except GitError as exc:
        # Not 1: a diff that could not run must not look like a verdict.
        print(f"ha-customs: {exc}", file=sys.stderr)
        return 2
    if not _emitted(report, args.format, args.save_json):
        counts = ", ".join(f"{len(v)} {k}" for k, v in report.changed_files.items())
        print(f"{report.target} {report.ref_a or '(first release)'} -> {report.ref_b}: new risk {report.score}/100 ({report.level})")
        print(f"  whole-version score {report.score_before} -> {report.score_after}; integration files: {counts}")
        _print_findings(report.findings)
        if report.resolved:
            print(f"  {len(report.resolved)} finding(s) no longer present")
        if report.capabilities_added:
            print("  new capabilities: " + ", ".join(f"{c} ({DESCRIPTIONS[c]})" for c in report.capabilities_added))
        _print_coverage(report)
        _print_llm(report)
    return 1 if args.fail_above is not None and report.score > args.fail_above else 0


if __name__ == "__main__":
    sys.exit(main())
