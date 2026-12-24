"""frost's own command line: the flags, and where they stop.

Kept apart from `cli`, which decides what each flag does. The man page, the
shell completion and the splitter below all read the parser, so a flag is
defined once and nothing can drift from it.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse

from . import __version__


def build_parser() -> argparse.ArgumentParser:
    """frost's own options. One definition, so nothing can drift from it."""
    # No abbreviations. split_argv decides where frost's options end by
    # knowing which of them take a value, and `--trace-to` for
    # `--trace-to-file` was accepted by argparse and unknown to it, so the
    # file name became the script.
    ap = argparse.ArgumentParser(
        prog="frost",
        description="Run a frost script.",
        allow_abbrev=False)
    ap.add_argument("--version", action="version",
                    version=f"frost {__version__}")
    ap.add_argument("script", nargs="?", help="path to a .frost file")
    ap.add_argument("--try", dest="try_mode", action="store_true",
                    help="open a scratchpad for trying chunk expressions")
    ap.add_argument("args", nargs="*",
                    help="arguments passed to the script, not to frost")
    ap.add_argument("--format", dest="fmt", action="store_true",
                    help="print the script in canonical layout")
    ap.add_argument("--write", action="store_true",
                    help="with --format, rewrite the file in place")
    ap.add_argument("--check", action="store_true",
                    help="parse only; do not run")
    ap.add_argument("--ast", action="store_true",
                    help="parse and dump the syntax tree")
    ap.add_argument("--trace", action="store_true",
                    help="print each statement as it runs")
    ap.add_argument("--run-id", metavar="ID", dest="run_id",
                    help="identity for this execution; otherwise FROST_RUN_ID, "
                         "otherwise generated")
    ap.add_argument("--trace-to-file", metavar="FILE", dest="trace_to_file",
                    help="write the trace to a file instead of standard error")
    ap.add_argument("--explain", action="store_true",
                    help="describe what the script can do, without running it")
    ap.add_argument("--sarif", action="store_true",
                    help="findings as SARIF, for code scanning on a pull "
                         "request")
    ap.add_argument("--exit-codes", action="store_true", dest="exit_codes",
                    help="what each exit status means")
    ap.add_argument("--completion", metavar="SHELL",
                    choices=["bash", "zsh"],
                    help="print a completion script for bash or zsh")
    ap.add_argument("--json", action="store_true",
                    help="emit the result as JSON: the manifest with "
                         "--explain, and otherwise the diagnostics, with a "
                         "repair for each one that has a mechanical fix")
    ap.add_argument("--repair", action="store_true",
                    help="apply every high-confidence repair and print the "
                         "result; refuses to write unless it then parses")
    ap.add_argument("--policy", metavar="FILE",
                    help="check the script against a policy file, "
                         "then run it only if it passes")
    ap.add_argument("--watch", action="store_true",
                    help="re-run the review whenever the script changes, "
                         "until interrupted")
    ap.add_argument("--brief", action="store_true",
                    help="one line per script: what it touches and the "
                         "verdict, for a log with forty of them in it")
    ap.add_argument("--no-policy", action="store_true", dest="no_policy",
                    help="ignore a frost.policy found beside the script")
    ap.add_argument("--keystore", metavar="FILE",
                    help="the keystore that 'the secret ...' reads from")
    ap.add_argument("--role", metavar="ROLE",
                    help="the role this run acts as; decides which secrets "
                         "it may read")
    ap.add_argument("--lock", action="store_true",
                    help="record the sha256 of every module in <script>.lock")
    ap.add_argument("--frozen", action="store_true",
                    help="refuse to run if any module differs from the "
                         "lockfile")
    ap.add_argument("--approve", action="store_true",
                    help="record what the script may do, in "
                         "<script>.approved")
    ap.add_argument("--as-approved", action="store_true",
                    dest="as_approved",
                    help="insist on an approval: refuse if there is none, or "
                         "if the script gained a capability since it")
    ap.add_argument("--against", metavar="FILE",
                    help="compare the manifest with a recorded approval, "
                         "without running anything")
    ap.add_argument("--policy-from", action="store_true", dest="policy_from",
                    help="write a starter policy describing what this script "
                         "already does")
    ap.add_argument("--sign-with", metavar="KEYFILE", dest="sign_with",
                    help="sign the approval with this key")
    ap.add_argument("--approver", metavar="NAME",
                    help="who is approving; recorded inside the signature")
    ap.add_argument("--commit", metavar="SHA",
                    help="the revision this approval was read against")
    ap.add_argument("--new-approver-key", metavar="KEYFILE",
                    dest="new_approver_key",
                    help="write a new signing key and print its public half")
    ap.add_argument("--events", metavar="FILE",
                    help="write one JSON object per event, for Splunk, New "
                         "Relic and anything else that reads NDJSON; - for "
                         "standard error")
    ap.add_argument("--events-format", metavar="FORMAT", dest="events_format",
                    choices=["ndjson", "otel"], default="ndjson",
                    help="ndjson (default, streamed) or otel (OTLP/JSON "
                         "traces, written when the run ends)")
    ap.add_argument("--egress-rules", metavar="FORMAT", dest="egress_rules",
                    choices=["squid", "list"],
                    help="write the host allow-list as configuration for the "
                         "proxy that can enforce it")
    ap.add_argument("--deadline", metavar="SECONDS", type=float,
                    help="stop the whole run after this long, running any "
                         "cleanup on the way out")
    ap.add_argument("--strict", action="store_true",
                    help="with --check, exit 1 when the verdict is dangerous "
                         "rather than only reporting it")
    ap.add_argument("--max-output", metavar="SIZE", dest="max_output",
                    help="the most a run may return from its commands, as "
                         "'10MB' or '500kb'; the child is killed at the "
                         "ceiling rather than measured after the fact")
    ap.add_argument("--max-one-command", metavar="SIZE", dest="max_command",
                    help="the most any single command may return")
    ap.add_argument("--max-written", metavar="SIZE", dest="max_written",
                    help="the most a run may write to files")
    ap.add_argument("--enforce-hosts", action="store_true",
                    dest="enforce_hosts",
                    help="check a command's real destination before it runs, "
                         "so a computed URL can be allowed rather than only "
                         "refused")
    ap.add_argument("--automated", action="store_true",
                    help="this run is unattended: refuse anything that would "
                         "widen what a script may do")
    ap.add_argument("--ignore-approval", action="store_true",
                    dest="ignore_approval",
                    help="run even though <script>.approved says otherwise")
    ap.add_argument("--record", metavar="FILE",
                    help="run the script and write down everything it did")
    ap.add_argument("--replay", metavar="FILE",
                    help="run the script against a recording, spawning "
                         "nothing and changing nothing")
    ap.add_argument("--sandbox", action="store_true",
                    help="hold the boundary the policy declares; refuses to "
                         "run if it cannot be enforced here")
    return ap


def value_options(parser: argparse.ArgumentParser) -> set[str]:
    """Which of frost's own flags consume the token after them.

    Read off the parser rather than kept in a list beside it. The list version
    was missing `--trace-to-file` the moment it was added, which made
    `frost --trace-to-file out.log s.frost` treat out.log as the script, a
    silent misparse, since argparse then complained about something else
    entirely.
    """
    out: set[str] = set()
    for action in parser._actions:
        if action.option_strings and action.nargs != 0:
            out.update(action.option_strings)
    return out


def split_argv(argv: list[str],
               value_taking: set[str] | None = None) -> tuple[list[str], list[str]]:
    """Separate frost's own options from the script's arguments.

    frost's options end at the script path; everything after it belongs to the
    script, exactly as with `python script.py --flag`. Without this, a script
    that takes `--check` as its own argument could never be given one, because
    argparse would claim the flag for frost.
    """
    if value_taking is None:
        # Deriving it is the default rather than the opt-in. An empty default
        # does not fail loudly, it misparses quietly, which is how the stale
        # list went unnoticed in the first place.
        value_taking = value_options(build_parser())
    own = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("-") and arg != "-":
            own.append(arg)
            if arg in value_taking and i + 1 < len(argv):
                own.append(argv[i + 1])
                i += 1
            i += 1
            continue
        own.append(arg)                  # the script path
        return own, list(argv[i + 1:])
    return own, []


def parse_size(text: str) -> int:
    """A size written on the command line, as bytes.

    Accepts what a person types: `10MB`, `10 mb`, `500kb`, `2048`. Decimal
    units, matching the policy language, because a flag that means one thing
    and a rule that means another is a bug waiting for the day the two
    disagree by 4.8 percent.
    """
    from .audit import BYTE_UNITS

    cleaned = text.strip().lower().replace(" ", "")
    number, unit = cleaned, ""
    for i, ch in enumerate(cleaned):
        if not (ch.isdigit() or ch == "."):
            number, unit = cleaned[:i], cleaned[i:]
            break
    if not number:
        raise ValueError(f"{text!r} is not a size; try 10MB")
    try:
        amount = float(number)
    except ValueError:
        raise ValueError(f"{text!r} is not a size; try 10MB") from None
    scale = BYTE_UNITS.get(unit or "bytes")
    if scale is None:
        raise ValueError(f"{unit!r} is not a size unit; try MB, kb or bytes")
    if amount <= 0:
        raise ValueError(f"a limit of {text} allows nothing at all")
    return int(amount * scale)
