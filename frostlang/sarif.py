"""Findings in the format code review tools already read.

`--json` is frost's own shape and is the right thing for an agent, which can
be told what the fields mean. A pull request cannot be told anything. GitHub,
GitLab and every code-scanning tool in between read SARIF, and a finding that
arrives as SARIF appears as an annotation on the diff line it concerns, in
front of the person deciding whether to merge.

That is the whole argument. The analysis was already there; what was missing
was arriving at the moment somebody is looking. A refusal in a CI log is read
by whoever opens the log, which on a green-enough day is nobody.

Nothing here re-derives anything. A `Diagnostic` already carries a severity, a
stable code, a line, a column, a hint and any repairs, and this is a remapping
of those onto the vocabulary the tools expect.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .diagnostics import Diagnostic


SCHEMA = ("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
          "Schemas/sarif-schema-2.1.0.json")
VERSION = "2.1.0"

# frost grades findings for a person reading a manifest; SARIF has three
# levels and tools colour them. `danger` is not "an error in the code", it is
# "this will do something you should look at", which is what a warning is for
# in a review tool. Only a genuine refusal is an error.
LEVELS = {
    "error": "error",
    "danger": "warning",
    "caution": "warning",
    "warning": "warning",
    "note": "note",
    "forbid": "error",
}


def _level(severity: str) -> str:
    return LEVELS.get(severity, "warning")


def _rule(code: str,
          diagnostics: list[Diagnostic]) -> dict[str, Any]:
    """One rule entry, described by the first finding that used it."""
    first = next(d for d in diagnostics if d.code == code)
    rule: dict[str, Any] = {
        "id": code,
        "name": code.replace("-", " ").title().replace(" ", ""),
        "shortDescription": {"text": first.message},
        "defaultConfiguration": {"level": _level(first.severity)},
    }
    if first.hint:
        rule["fullDescription"] = {"text": first.hint}
    return rule


def _location(path: str,
              diagnostic: Diagnostic) -> dict[str, Any]:
    region: dict[str, Any] = {"startLine": max(1, diagnostic.line or 1)}
    if diagnostic.column:
        region["startColumn"] = diagnostic.column
    if diagnostic.source:
        region["snippet"] = {"text": diagnostic.source}
    return {"physicalLocation": {
        "artifactLocation": {"uri": path},
        "region": region,
    }}


def _fixes(path: str,
           diagnostic: Diagnostic) -> list[dict[str, Any]]:
    """A repair, as a whole-line replacement a tool can offer to apply.

    Only replacements are expressed. An insertion whose position frost is not
    certain of would become a one-click edit somebody trusts, and the
    confidence levels exist precisely so that guesses are not applied
    unattended.
    """
    out = []
    for repair in diagnostic.repairs:
        if repair.kind != "replace-line" or repair.confidence == "guess":
            continue
        out.append({
            "description": {"text": f"{repair.why} ({repair.confidence})"},
            "artifactChanges": [{
                "artifactLocation": {"uri": path},
                "replacements": [{
                    "deletedRegion": {"startLine": repair.line,
                                      "endLine": repair.line},
                    "insertedContent": {"text": repair.text},
                }],
            }],
        })
    return out


def report(path: str, diagnostics: list[Diagnostic],
           version: str = "0") -> dict[str, Any]:
    """A SARIF log for one script."""
    codes = []
    for d in diagnostics:
        if d.code not in codes:
            codes.append(d.code)

    results = []
    for d in diagnostics:
        result: dict[str, Any] = {
            "ruleId": d.code,
            "level": _level(d.severity),
            "message": {"text": d.message
                        + (f" ({d.hint})" if d.hint else "")},
            "locations": [_location(path, d)],
        }
        fixes = _fixes(path, d)
        if fixes:
            result["fixes"] = fixes
        results.append(result)

    return {
        "$schema": SCHEMA,
        "version": VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "frost",
                "version": version,
                "informationUri": "https://github.com/keithadler/frost",
                "rules": [_rule(c, diagnostics) for c in codes],
            }},
            "results": results,
        }],
    }


def merge(
        logs: list[dict[str, Any]],
) -> dict[str, Any]:
    """Several SARIF logs as one, with a single run.

    Code scanning refuses more than one run per category in an upload, so a
    tool that reports on many files has to combine them: one tool, one run,
    every result. Emitting a file per script and uploading the directory
    looked reasonable and was rejected outright, which is the sort of thing
    only running it tells you.
    """
    results: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}
    driver: dict[str, Any] | None = None
    for log in logs:
        for run in log.get("runs", []):
            driver = driver or dict(run["tool"]["driver"])
            for rule in run["tool"]["driver"].get("rules", []):
                rules.setdefault(rule["id"], rule)
            results.extend(run.get("results", []))
    if driver is None:
        driver = {"name": "frost", "informationUri":
                  "https://github.com/keithadler/frost"}
    driver = dict(driver)
    driver["rules"] = [rules[k] for k in sorted(rules)]
    return {"$schema": SCHEMA, "version": VERSION,
            "runs": [{"tool": {"driver": driver}, "results": results}]}


def merge_files(directory: str, out: str) -> int:
    """Combine every .sarif in a directory into one file. Used by the Action."""
    import os

    logs = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".sarif"):
            continue
        with open(os.path.join(directory, name)) as fh:
            try:
                logs.append(json.load(fh))
            except ValueError:
                continue          # a script that produced nothing usable
    with open(out, "w") as fh:
        json.dump(merge(logs), fh, indent=2)
        fh.write("\n")
    return len(logs)


def dump(path: str, diagnostics: list[Diagnostic], version: str = "0") -> str:
    return json.dumps(report(path, diagnostics, version), indent=2) + "\n"
