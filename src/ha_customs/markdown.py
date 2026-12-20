"""Markdown report, for people (a registry page, a pull request comment).

Messages, snippets and paths quote the audited repository, which is hostile data: they are shown,
never interpreted. Nothing from it can open a link, inject HTML, mention a GitHub user or break out
of the layout.
"""

from __future__ import annotations

import re

from .capabilities import DESCRIPTIONS
from .coverage import gaps
from .llm import clean
from .models import Finding, Report, ordered

_PUNCTUATION = re.compile(r"([!-/:-@\[-`{-~])")  # every ASCII punctuation character, all escapable
_WORD_JOINER = "⁠"  # invisible; keeps "@name" from becoming a GitHub mention


def text(value: object, limit: int = 300) -> str:
    """Audited text as literal Markdown text."""
    escaped = _PUNCTUATION.sub(r"\\\1", clean(str(value), limit))
    return escaped.replace("@", "@" + _WORD_JOINER)


def code(value: object, limit: int = 200) -> str:
    """Audited text as an inline code span: rendered verbatim, never linked."""
    body = clean(str(value), limit)
    if not body:
        return ""
    fence = "`" * (max((len(run) for run in re.findall(r"`+", body)), default=0) + 1)
    pad = " " if body[0] == "`" or body[-1] == "`" else ""
    return f"{fence}{pad}{body}{pad}{fence}"


def render(report: Report) -> str:
    lines = [f"# ha-customs {report.kind}: {text(report.public_target)}", ""]
    if report.kind == "diff":
        lines += _diff_summary(report)
    else:
        what = "Release zip compared with its tag. " if report.kind == "release" else ""
        lines += [f"{what}**Risk {report.score}/100 ({report.level}).**", ""]
    lines += ["A score sorts integrations for review. It is not a safety certificate.", ""]
    lines += _coverage(report)
    lines += _findings("Findings", report.findings, report.root)
    if report.kind == "diff" and report.resolved:
        lines += _findings("No longer present", report.resolved)
    if report.kind != "diff" and report.capabilities:
        lines += ["## Capabilities", "", "What the code can do: evidence, not a verdict, and not scored.", ""]
        lines += [f"- {_capability(c)}" for c in report.capabilities] + [""]
    if report.health:
        lines += ["## Project health", ""]
        lines += [f"- {key}: {text(value)}" for key, value in report.health.items()] + [""]
    hosts = report.new_hosts if report.kind == "diff" else list(report.hosts)
    if hosts:
        title = "New hosts named in the code" if report.kind == "diff" else "Hosts named in the code"
        lines += [f"## {title}", ""] + [f"- {code(h)}" for h in hosts] + [""]
    lines += _llm(report)
    from . import __version__

    lines += ["---", "", f"ha-customs {__version__}, report schema v{report.header()['schema_version']}.", ""]
    return "\n".join(lines)


def _diff_summary(report: Report) -> list[str]:
    counts = ", ".join(f"{len(v)} {k}" for k, v in report.changed_files.items()) or "none"
    start = f"From {code(report.ref_a)} ({code(report.sha_a[:12])})" if report.ref_a else "First release: nothing before"
    return [
        f"{start} to {code(report.ref_b)} ({code(report.sha_b[:12])}).",
        "",
        (f"**New risk {report.score}/100 ({report.level}).** Whole-version score "
         f"{report.score_before} to {report.score_after}. Integration files: {counts}."),
        "",
        "Release zip compared with its tag: " + ("yes." if report.release_audited else "no."),
        "",
        *([f"**New capabilities:** {', '.join(_capability(c, ' (') + ')' for c in report.capabilities_added)}.", ""]
          if report.capabilities_added else []),
    ]


def _capability(name: str, sep: str = ": ") -> str:
    description = DESCRIPTIONS.get(name)
    return f"`{name}`" + (f"{sep}{description}" if description else "")


def _coverage(report: Report) -> list[str]:
    cov = report.coverage
    if cov is None:
        return []
    scope = " of what changed" if report.kind == "diff" else ""
    out = [f"## Coverage{scope}", ""]
    if cov["complete"]:
        return [*out, "Every file that can run was read.", ""]
    out += ["The score only speaks for what was read.", ""] + [f"- {gap}" for gap in gaps(cov)]
    if cov["not_read"]:
        out += ["", "Not read: " + ", ".join(code(p) for p in cov["not_read"][:20])]
    return [*out, ""]


def _location(f: Finding, root: str | None) -> str:
    file = f.to_dict(root)["file"]
    if not file:
        return ""
    return " in " + code(f"{file}:{f.line}" if f.line else file)


def _findings(title: str, findings: list[Finding], root: str | None = None) -> list[str]:
    if not findings:
        return [f"## {title}", "", "None.", ""]
    out = [f"## {title} ({len(findings)})", ""]
    for f in ordered(findings):
        message = f.to_dict(root)["message"]
        out.append(f"- **{f.severity.name}** {text(f.rule_id, 40)}: {text(message, 500)}{_location(f, root)}")
        if f.snippet:
            out.append(f"  {code(f.snippet)}")
    return out + [""]


def _llm(report: Report) -> list[str]:
    result = report.llm
    if result is None:
        return []
    out = ["## Language model review", "",
           "Probabilistic, and kept apart from the score above: it can be wrong both ways and can be misled.", "",
           f"Status: {text(result.status)}.", ""]
    if result.status != "reviewed":
        return out
    out += [(f"{code(result.served_model or result.model)}, prompt v{text(result.prompt_version)}: "
             f"model score {result.score}/100, {len(result.rejected)} finding(s) discarded as unverifiable."), ""]
    for f in ordered(result.findings):
        out.append(f"- **{f.severity.name}** {text(f.rule_id, 40)} ({text(f.confidence or 'unknown')} confidence): "
                   f"{text(f.message, 500)}{_location(f, None)}")
        if f.snippet:
            out.append(f"  {code(f.snippet)}")
    return out + [""]
