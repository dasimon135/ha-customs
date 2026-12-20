"""What an integration is able to do, read from its static findings.

Evidence of capability, not of intent: most integrations that serve a card or open a socket are honest. What
matters in an update is a capability the integration did not have before ("runs a program for the first
time"), which one more call of a kind it already made does not show. Never part of the score.
"""

from __future__ import annotations

from collections.abc import Iterable

from .models import Finding
from .rules.code import CREDENTIALS

BY_RULE = {
    "CODE010": "process_exec",
    "CODE011": "process_exec",
    "CODE001": "dynamic_code",
    "CODE002": "dynamic_code",
    "CODE003": "dynamic_code",
    "CODE004": "dynamic_code",
    "CODE020": "dynamic_code",
    "CODE040": "dynamic_code",
    "CODE060": "native_code",
    "CODE070": "native_code",
    "NET020": "raw_socket",
    "CODE050": "fs_outside",
    "CODE051": "fs_outside",
    "CODE030": "sensitive_ref",
    "CODE031": "ha_credentials",
    "CODE080": "runtime_install",
    "CODE090": "serves_frontend",
}

# For people: what each capability means.
DESCRIPTIONS = {
    "process_exec": "runs other programs",
    "dynamic_code": "runs code built or loaded at runtime",
    "native_code": "loads native or compiled code",
    "raw_socket": "opens raw network connections",
    "fs_outside": "writes or deletes outside its folder",
    "sensitive_ref": "names Home Assistant's sensitive files",
    "ha_credentials": "reaches or creates Home Assistant credentials",
    "runtime_install": "installs packages while running",
    "serves_frontend": "serves files or JavaScript to the browser",
}


def capabilities(findings: Iterable[Finding]) -> list[str]:
    """Sorted capability names. A model finding is a guess, not evidence: it is left out."""
    found: set[str] = set()
    for f in findings:
        if f.source != "static" or f.rule_id not in BY_RULE:
            continue
        found.add(BY_RULE[f.rule_id])
        if f.rule_id == "CODE030" and any(f"'{c}'" in f.message for c in CREDENTIALS):
            found.add("ha_credentials")
    return sorted(found)
