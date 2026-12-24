"""One script, from parsed to finished.

`main` used to be a single function of some 850 lines, and its real content
was an order: what may be asked of a script before anything can refuse it, and
what has to agree before it runs. That order is now `PHASES`, at the bottom of
this file, and each step in it is a function that can be read on its own.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import contextlib
import os
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING, Any, TextIO

from . import __version__, diagnostics
from . import modules as M
from .audit import (
    PolicyError,
    audit,
    check,
    find_dangers,
    parse_policy,
    summarise,
    verdict,
)
from .console import (
    emit_json,
    emit_sarif,
    paint,
    paint_verdict,
    report,
    unusable,
)
from .diagnostics import collect_diagnostics
from .interp import DeadlineExceeded, FrostError, Interpreter, VolumeExceeded
from .options import parse_size
from .program_audit import audit_program, check_all_ceilings, describe_program

if TYPE_CHECKING:
    from . import ast as A
    from .audit import Capabilities, Finding, PolicyFinding, Rule
    from .baseline import CapabilitySet
    from .diagnostics import Diagnostic
    from .journal import Journal
    from .keystore import Keystore
    from .modules import Program
    from .program_audit import ProgramCapabilities
    from .sandbox import Sandbox
    from .telemetry import Sink


POLICY_NAME = "frost.policy"


def nearby_policy(script: str) -> str | None:
    """The policy beside the script, or above it, or None.

    Walks up from the script's own folder rather than from the working
    directory, so running a script from elsewhere finds the policy that was
    written for it. Stops at the filesystem root and at a .git, because a
    policy from outside the project is somebody else's contract.
    """
    if not script or script == "-":
        return None
    here = os.path.dirname(os.path.abspath(script))
    while True:
        candidate = os.path.join(here, POLICY_NAME)
        if os.path.isfile(candidate):
            return candidate
        if os.path.isdir(os.path.join(here, ".git")):
            return None
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent


def open_sandbox(
        opts: argparse.Namespace) -> tuple[Sandbox | None, str | None]:
    """Build the boundary, and prove it can be held before running anything.

    Fails closed at every step. A sandbox that is declared but not enforced
    is worse than none, because somebody will rely on it.
    """
    from . import sandbox as S
    from .audit import PolicyError, boundary_from, parse_policy

    if not opts.policy:
        return None, ("--sandbox needs a policy to say what is allowed.\n"
                      "  Declare one:  sandbox may run \"git\"")
    try:
        with open(opts.policy) as fh:
            rules = parse_policy(fh.read())
    except OSError as e:
        return None, f"cannot read policy: {e}"
    except PolicyError as e:
        return None, str(e)

    boundary = boundary_from(rules)
    if not boundary.declared:
        return None, (f"{opts.policy} declares no sandbox boundary.\n"
                      f"  Add one, for example:  sandbox may run \"git\"\n"
                      f"  A policy says what is forbidden; a sandbox has to "
                      f"say what is allowed.")

    try:
        S.require_backend()
    except S.SandboxError as e:
        return None, f"{e.msg}\n  hint: {e.hint}"

    working, detail = S.self_test(limit_reads=False)
    if not working:
        return None, (f"the sandbox backend is present but did not confine a "
                      f"test command: {detail}\n"
                      f"  Refusing to run, because a boundary that does not "
                      f"hold is worse than none.")

    root = os.path.dirname(os.path.abspath(opts.script)) or "."
    try:
        return S.Sandbox(boundary, root), None
    except S.SandboxError as e:
        return None, f"{e.msg}\n  hint: {e.hint}"


def open_keystore(opts: argparse.Namespace) -> tuple[Keystore | None, str | None]:
    """Load and unlock the keystore, if one was named.

    Returns (keystore, error message). Unlocking here rather than at the
    first `the secret ...` means a wrong passphrase is reported before the
    script has done anything.
    """
    if not opts.keystore:
        return None, None
    from .keystore import Keystore, KeystoreError
    from .keystore_cli import read_passphrase
    try:
        store = Keystore.load(opts.keystore)
    except KeystoreError as e:
        return None, str(e)
    if opts.role:
        try:
            store.unlock(opts.role, read_passphrase(opts.role))
        except (KeystoreError, PermissionError) as e:
            return None, str(e)
    return store, None


def find_secret_names(tree: list[A.Node]) -> list[tuple[str | None, int]]:
    """Every `the secret "..."` in the tree, as (name-or-None, line)."""
    from . import ast as A
    from .audit import literal

    return [(literal(node.name), node.line) for node in A.walk(tree)
            if isinstance(node, A.SecretRef)]


def check_secret_access(tree: list[A.Node], store: Keystore | None,
                        role: str | None) -> list[tuple[str, int, str]]:
    """Which secrets this script names that the role cannot read.

    Answerable from the tree and the keystore's plaintext metadata, with no
    passphrase, which is what lets the script be refused before it runs
    rather than failing part way through, having already done something.
    """
    from . import ast as A
    from .audit import literal

    denials = []
    seen = set()

    for node in A.walk(tree):
        if isinstance(node, A.SecretRef):
            name = literal(node.name)
            if name is not None and (name, node.line) not in seen:
                seen.add((name, node.line))
                if store is None:
                    denials.append((name, node.line, "no keystore is open"))
                elif name not in store.names:
                    denials.append((name, node.line,
                                    "the keystore has no such secret"))
                elif role is None:
                    denials.append((name, node.line, "no role was given"))
                elif not store.may_read(name, role):
                    allowed = ", ".join(store.roles_for(name))
                    denials.append((name, node.line,
                                    f"{role!r} may not read it "
                                    f"(allowed: {allowed})"))
    return denials


def audit_json(path: str, caps: Capabilities, findings: list[Finding],
               source_lines: list[str]) -> dict[str, Any]:
    def src(n: int) -> str:
        return source_lines[n - 1].strip() if 0 < n <= len(source_lines) else ""
    return {
        "script": path,
        "summary": summarise(caps),
        "verdict": verdict(findings),
        "commands": [
            {"program": c.program, "args": c.args, "line": c.line,
             "source": src(c.line), "checked": c.checked or c.result_examined,
             "timeout": c.timeout, "in_pipe": c.in_pipe}
            for c in caps.commands],
        "reads": [{"path": p, "line": n, "source": src(n)}
                  for p, n in caps.reads],
        "writes": [{"path": p, "line": n, "source": src(n)}
                   for p, n in caps.writes],
        "deletes": [{"path": p, "line": n, "source": src(n)}
                    for p, n in caps.deletes],
        "environment": [{"name": p, "line": n} for p, n in caps.env_reads],
        "exits": sorted({c for c, _ in caps.exit_codes}),
        "findings": [
            {"severity": f.severity, "title": f.title, "detail": f.detail,
             "line": f.line, "source": src(f.line)}
            for f in findings],
    }


# ------------------------------------------------------------------- a session

@dataclass
class Session:
    """One script that parsed, on its way through the phases below.

    A phase takes the session and returns an exit status to stop there, or
    None to carry on to the next. What a later phase needs from an earlier one
    is a field here, so the hand-offs can be read in one place.
    """

    opts: argparse.Namespace
    source: str
    program: Program
    automated: bool = False

    run_id: str = ""
    run_id_from: str = ""
    # Every rule that applies, from wherever it came, and where that was.
    rules: list[Rule] = field(default_factory=list)
    provenance: list[dict[str, Any]] = field(default_factory=list)
    keystore: Keystore | None = None
    events: Sink | None = None
    # Why the script was refused, for the event that closes the run.
    refusal: dict[str, Any] = field(default_factory=dict)

    @property
    def script(self) -> str:
        path: str = self.opts.script
        return path

    @property
    def tree(self) -> list[A.Node]:
        return self.program.tree

    @cached_property
    def source_lines(self) -> list[str]:
        return self.source.splitlines()

    @cached_property
    def program_caps(self) -> ProgramCapabilities:
        """The audit of the whole closure, done once however many ask."""
        return audit_program(self.program)

    @property
    def caps(self) -> Capabilities:
        return self.program_caps.merged

    def line_text(self, line: int) -> str | None:
        """One line of the script, or None for a line it does not have."""
        if 0 < line <= len(self.source_lines):
            return self.source_lines[line - 1].strip()
        return None

    def diagnose(self, findings: Iterable[Finding]) -> list[Diagnostic]:
        return [diagnostics.from_finding(f, self.source) for f in findings]

    def tell(self, event: str, **fields: Any) -> None:
        if self.events is not None:
            self.events.emit(event, **fields)

    def refuse(self, by: str, /, **fields: Any) -> int:
        """Exit status 3, with the reason kept for the event log."""
        self.refusal = {"refused": by, **fields}
        return 3

    def finish(self, status: int, **fields: Any) -> int:
        """Close the event log, whatever happened.

        A monitoring system that only hears about runs which got as far as
        starting is missing exactly the ones somebody needs to look at. Safe
        to call twice: a run closes its own log with more to say, and the
        second call finds nothing open.
        """
        events, self.events = self.events, None
        if events is not None:
            events.emit("run.finish", status=status, **fields, **self.refusal)
            events.close()
        return status


# ------------------------------------------- phases: recording and inspecting

def lock_modules(s: Session) -> int | None:
    """--lock"""
    if not s.opts.lock:
        return None
    path = M.lock_path(s.script)
    M.write_lock(s.program, path)
    print(f"wrote {path} ({len(s.program.modules)} file(s))")
    return 0


def check_frozen(s: Session) -> int | None:
    """--frozen"""
    if not s.opts.frozen:
        return None
    try:
        drift = M.check_lock(s.program, M.lock_path(s.script))
    except M.ModuleError as e:
        return unusable(e.msg, e.hint)
    if not drift:
        return None
    for item in drift:
        sys.stderr.write(f"REFUSED: {item}\n")
    sys.stderr.write("\nthe program does not match its lockfile; "
                     "it was not run.\n")
    return 3


def print_changes(before: CapabilitySet, after: CapabilitySet,
                  indent: str = "") -> tuple[list[str], list[str]]:
    """Say what `after` may do that `before` could not, and the reverse."""
    from . import baseline as B
    gained, lost = B.widenings(before, after), B.narrowings(before, after)
    for item in gained:
        print(f"{indent}wider:    {item}")
    for item in lost:
        print(f"{indent}narrower: {item}")
    return gained, lost


def record_approval(s: Session) -> int | None:
    """--approve"""
    if not s.opts.approve:
        return None
    from . import baseline as B
    path = B.path_for(s.script)
    try:
        previous = B.read(path)
    except B.BaselineError:
        previous = None                    # nothing approved yet is no fault

    key = None
    if s.opts.sign_with:
        from . import signing
        try:
            key = signing.read_key(s.opts.sign_with)
        except signing.SigningError as e:
            return unusable(e.msg)
    try:
        B.write(s.script, s.caps, path, sign_with=key,
                approver=s.opts.approver,
                commit=s.opts.commit or os.environ.get("GITHUB_SHA"))
    except Exception as e:
        return unusable(f"cannot sign the approval: {e}")

    signed = f", signed by {s.opts.approver or 'unnamed'}" if key else ""
    print(f"wrote {path}{signed}")
    if previous is not None:
        print_changes(previous, B.capability_set(s.caps), indent="  ")
    return 0


def dump_tree(s: Session) -> int | None:
    """--ast"""
    if not s.opts.ast:
        return None
    import pprint
    pprint.pprint(s.tree)
    return 0


def identify_run(s: Session) -> int | None:
    from . import runid
    try:
        s.run_id, s.run_id_from = runid.resolve(s.opts.run_id, os.environ)
    except runid.RunIdError as e:
        return unusable(e.msg, e.hint)
    return None


def load_site_rules(s: Session) -> int | None:
    from . import site
    try:
        s.rules, s.provenance = site.load()
    except site.SitePolicyError as e:
        return unusable(e.msg, e.hint)
    return None


def print_starter_policy(s: Session) -> int | None:
    """--policy-from"""
    if not s.opts.policy_from:
        return None
    from . import scaffold
    sys.stdout.write(scaffold.policy_for(s.script, s.caps))
    return 0


def compare_with_approval(s: Session) -> int | None:
    """--against"""
    if not s.opts.against:
        return None
    from . import baseline as B
    try:
        approved = B.read(s.opts.against)
    except B.BaselineError as e:
        return unusable(e.msg, e.hint)
    gained, lost = print_changes(approved, B.capability_set(s.caps))
    if not gained and not lost:
        print("unchanged: it can do exactly what it was approved to do.")
    if B.predates_arguments(approved):
        print(f"note: {B.PREDATES} Approve it again with --approve to have "
              f"them compared.")
    # Reviewing is reading, so this reports rather than refuses, except when
    # something widened, which is the answer CI needs to act on.
    return 3 if gained else 0


def explain(s: Session) -> int | None:
    """--explain"""
    if not s.opts.explain:
        return None
    from . import site
    findings = (find_dangers(s.caps)
                + check_all_ceilings(s.program, s.program_caps))
    findings.sort(key=lambda f: f.line)
    if s.opts.sarif:
        emit_sarif(s.script, s.diagnose(findings))
        return 0
    if s.opts.json:
        emit_json(audit_json(s.script, s.caps, findings, s.source_lines))
        return 0

    print(f"{s.script}\n" + "=" * len(s.script))
    print(summarise(s.caps))
    if len(s.program.modules) > 1:
        print(f"\nBuilt from {len(s.program.modules)} files: "
              + ", ".join(sorted(s.program.modules)))
    print()
    print(describe_program(s.program, s.program_caps))
    if findings:
        print()
        label = {"danger": "DANGER ", "caution": "caution", "note": "note   "}
        print("Findings:")
        for f in findings:
            marker = paint(f"[{label[f.severity]}]", f.severity)
            print(f"  {marker} line {f.line}  {f.title}")
            print(paint(f"             {f.detail}", "note"))
    print()
    for line in site.describe(s.provenance):
        print(line)
    if s.provenance:
        print()
    seen = verdict(findings)
    print(f"Verdict: {paint_verdict(seen)}")
    return 0 if seen in ("clean", "caution") else 1


# --------------------------------------------- phases: the rules that apply

def open_events(s: Session) -> int | None:
    """--events

    Opened here, before anything can refuse. The refusal is the event a
    security team most wants, and while the sink was created further down
    every refusal returned before it existed.
    """
    # Analysis never runs a script, so it produces no run to report on.
    if not s.opts.events or s.opts.check or s.opts.brief:
        return None
    from . import baseline as B
    from . import telemetry as T
    try:
        stream = (sys.stderr if s.opts.events == "-"
                  else open(s.opts.events, "w"))  # noqa: SIM115
    except OSError as e:
        return unusable(f"cannot write the event log: {e}")
    s.events = (T.OtelSink(stream, run_id=s.run_id, script=s.script,
                           version=__version__)
                if s.opts.events_format == "otel"
                else T.Sink(stream, run_id=s.run_id, script=s.script))
    caps = s.caps
    s.tell("run.start",
           frost=__version__,
           run_id_from=s.run_id_from,
           automated=s.automated,
           policies=s.provenance,
           approved=os.path.exists(B.path_for(s.script)),
           declares={
               "programs": sorted({c.program for c in caps.commands
                                   if c.program}),
               "hosts": sorted({h for h, _ in caps.reaches}),
               "reads": len(caps.reads),
               "writes": len(caps.writes),
               "deletes": len(caps.deletes),
               "secrets": sorted({n for n, _, _ in caps.secret_reads if n}),
               "unknowable": caps.dynamic,
           })
    return None


def load_policy(s: Session) -> int | None:
    """The project's rules, on top of the host's."""
    opts = s.opts
    # A policy sitting beside the script is one somebody wrote for it, and
    # requiring --policy on every invocation meant `frost init` handed people
    # two files and a flag to type forever. Found rather than assumed: the
    # path used is printed, because a rule that applies without being asked
    # for has to be visible.
    if not opts.policy and not opts.no_policy:
        opts.policy = nearby_policy(s.script)
        if opts.policy and not opts.json and not opts.sarif:
            sys.stderr.write(f"frost: using {opts.policy}\n")
    if not opts.policy:
        return None

    from . import site
    try:
        with open(opts.policy) as fh:
            text = fh.read()
        # Added, never substituted. A project cannot widen a site rule because
        # there is no syntax that removes one, and `--policy` has never
        # replaced the host's rules.
        s.rules = s.rules + parse_policy(text)
    except OSError as e:
        return unusable(f"cannot read policy: {e}")
    except PolicyError as e:
        return unusable(str(e))
    s.provenance.append(site.note(opts.policy, text))
    return None


def print_egress_rules(s: Session) -> int | None:
    """--egress-rules"""
    if not s.opts.egress_rules:
        return None
    from . import egress
    sys.stdout.write(egress.render(s.opts.egress_rules, s.rules,
                                   s.opts.policy or "the host's rules"))
    return 0


def enforce_policy(s: Session) -> int | None:
    """Refuse a script that breaks a rule, and warn about the milder ones.

    Enforced whenever there are rules, from wherever they came. Checking only
    when --policy was passed would mean a machine's own policy applied solely
    to people who volunteered for it.
    """
    if not s.rules:
        return None
    # Once every source is known. `run.start` fires before this so a policy
    # that will not parse is still reported against a run, which means the
    # provenance it carries is only the host's.
    s.tell("policy.loaded", policies=s.provenance, rules=len(s.rules))

    findings = check(s.caps, s.rules, defer_unknown_hosts=s.opts.enforce_hosts)
    blocked = [f for f in findings if f.severity == "forbid"]
    # Only a refusal ends things here. Returning on a pass as well meant that
    # any policy at all turned `--json` into "report the policy and stop": the
    # script never ran, and `--check --json --strict` never reached its
    # verdict, so a dangerous script passed the gate whenever a frost.policy
    # sat beside it. A pass falls through with its warnings on standard error,
    # leaving standard output one document.
    if s.opts.json and blocked:
        emit_json(diagnostics.report(
            s.script,
            [diagnostics.from_policy_finding(f, s.source) for f in findings],
            False, 3))
    else:
        for finding in findings:
            report_violation(s, finding)

    if blocked:
        if not s.opts.json:
            from . import whynot
            sys.stderr.write(
                f"\n{len(blocked)} rule violation(s); the script was not "
                f"run.\n")
            sys.stderr.write(whynot.explain_refusals(findings, s.rules,
                                                     s.automated))
        return s.refuse("policy", policies=s.provenance,
                        rules=[{"what": f.what, "line": f.line,
                                "hint": f.hint} for f in blocked])
    if findings:
        s.tell("policy.warned",
               rules=[{"what": f.what, "line": f.line} for f in findings])
        sys.stderr.write("\npolicy passed with warnings.\n\n")
    return None


def report_violation(s: Session, finding: PolicyFinding) -> None:
    label = "REFUSED" if finding.severity == "forbid" else "warning"
    sys.stderr.write(f"{label}: {finding.what}\n")
    text = s.line_text(finding.line)
    # A shortfall, "at least one cleanup", is about the script as a whole, so
    # there is no line to point at.
    sys.stderr.write(f"  {s.script}\n" if text is None
                     else f"  {s.script}:{finding.line}  {text}\n")
    # The rule's own comment. A refusal that says only "no" leaves the reader
    # to guess what to do instead.
    if finding.hint:
        sys.stderr.write(f"  why: {finding.hint}\n")


def enforce_ceilings(s: Session) -> int | None:
    """An import declares what the module it names may do.

    Exceeding it is a refusal, not a warning: the point is that reading the
    entry file gives a sound upper bound on the whole program.
    """
    if len(s.program.modules) < 2:
        return None
    breaches = check_all_ceilings(s.program, s.program_caps)
    if not breaches:
        return None
    if s.opts.json:
        emit_json(diagnostics.report(s.script, s.diagnose(breaches), False, 3))
    else:
        for f in breaches:
            sys.stderr.write(f"REFUSED: {f.title}\n  {f.detail}\n")
        sys.stderr.write(
            f"\n{len(breaches)} import(s) exceeded what they declared; "
            f"the script was not run.\n")
    return s.refuse("ceiling", breaches=[{"what": f.title, "line": f.line}
                                         for f in breaches])


# ------------------------------------------------------ phases: the short reviews

def annotate(s: Session) -> int | None:
    """--check --sarif"""
    if not (s.opts.check and s.opts.sarif):
        return None
    emit_sarif(s.script, collect_diagnostics(s.script, s.source))
    return 0


def summarise_briefly(s: Session) -> int | None:
    """--brief

    Deliberately not a shortened manifest. It answers "is this worth opening"
    and nothing else, so the numbers are counts and the verdict is the same
    one --explain and --check report.
    """
    if not s.opts.brief:
        return None
    caps = audit(s.tree)
    seen = verdict(find_dangers(caps))
    counts = ((len(caps.commands), "program"),
              (len({h for h, _ in caps.reaches}), "host"),
              (len(caps.reads), "read"),
              (len(caps.writes), "write"),
              (len(caps.deletes), "delete"),
              (len({n for n, _, _ in caps.secret_reads}), "secret"))
    summary = ", ".join(f"{count} {noun}" + ("s" if count != 1 else "")
                        for count, noun in counts if count) or "nothing"
    print(f"{s.script}: {summary}, verdict {paint_verdict(seen)}")
    return 1 if s.opts.strict and seen == "dangerous" else 0


def check_only(s: Session) -> int | None:
    """--check

    Deliberately before the keystore: checking that a script is well formed
    must not require the credentials it will use, or it stops being usable as
    a pre-commit hook.

    It used to print "ok" and stop there, which was true and useless:
    `rm -rf /` parses. --json carried the verdict and the human form dropped
    it, so the reading most people get, from the flag most likely to be in a
    hook, was the one that said nothing.
    """
    if not s.opts.check:
        return None
    findings = find_dangers(audit(s.tree))
    seen = verdict(findings)
    if s.opts.json:
        emit_json(diagnostics.report(
            s.script, s.diagnose(findings), True, 0,
            {"statements": len(s.tree), "verdict": seen}))
    else:
        print(f"{s.script}: ok ({len(s.tree)} top-level statements), "
              f"verdict: {seen}")
        for f in findings:
            if f.severity == "danger":
                print(f"  {paint('[DANGER ]', 'danger')} line {f.line}  "
                      f"{f.title}")
        if seen == "dangerous" and not s.opts.strict:
            print("  (--check reports; --check --strict exits 1 on this)")
    # The exit code stays 0 without --strict. Changing it would turn every
    # existing pre-commit hook into a failing one on the day frost was
    # upgraded, which is how a safety feature gets removed rather than obeyed.
    # --explain has always exited 1 on a dangerous verdict, and --strict is
    # the same answer under the same conditions.
    return 1 if s.opts.strict and seen == "dangerous" else 0


# -------------------------------------------- phases: permission, then the run

def require_approval(s: Session) -> int | None:
    """Refuse a script that gained a capability since a person read it."""
    if s.opts.ignore_approval:
        return None
    from . import baseline as B
    path = B.path_for(s.script)
    signers = [k for r in s.rules if r.kind == "approval_signed"
               for k in (r.detail or [])]
    # `require an approval` in the policy makes the file mandatory, so an
    # organisation can insist centrally rather than hoping every caller
    # remembers the flag.
    demanded = (s.opts.as_approved or bool(signers)
                or any(r.kind == "approval" for r in s.rules))
    if not os.path.exists(path):
        if not demanded:
            return None
        return unusable(f"{s.script} has no approval, and one is required.",
                        hint="read what it does with --explain, then record "
                             "it with --approve")

    if signers:
        from . import signing
        try:
            whole = B.read_whole(path)
        except B.BaselineError as e:
            return unusable(e.msg)
        ok, why = signing.verify(whole, signers)
        if not ok:
            sys.stderr.write(
                f"REFUSED: the approval for {s.script} is not usable.\n"
                f"  {why}\n\n"
                f"The policy requires an approval signed by one of "
                f"{len(signers)} named approver(s).\n")
            return s.refuse("signature", reason=why, approvers=len(signers))
    try:
        approved = B.read(path)
    except B.BaselineError as e:
        return unusable(e.msg, e.hint)
    gained = B.widenings(approved, B.capability_set(s.caps))
    if not gained:
        return None
    for item in gained:
        sys.stderr.write(f"REFUSED: {item}\n")
    sys.stderr.write(
        f"\n{len(gained)} capability change(s) since {path}; "
        f"it was not run.\n"
        f"  See them in context with --explain, then re-approve "
        f"with --approve.\n")
    if B.predates_arguments(approved):
        sys.stderr.write(f"\n{B.PREDATES}\n")
    return s.refuse("approval", widenings=gained)


def unlock_secrets(s: Session) -> int | None:
    """Secrets are a capability like any other, so the refusal happens here,
    before anything runs: rather than at the line that reads one, by which
    point the script may already have done half its work.
    """
    if not s.opts.keystore and not find_secret_names(s.tree):
        return None
    s.keystore, problem = open_keystore(s.opts)
    if problem:
        return unusable(problem)
    denials = check_secret_access(s.tree, s.keystore, s.opts.role)
    if not denials:
        return None
    for name, line, why in denials:
        sys.stderr.write(f"REFUSED: the secret {name!r}: {why}\n")
        text = s.line_text(line)
        if text is not None:
            sys.stderr.write(f"  {s.script}:{line}  {text}\n")
    if s.opts.json:
        emit_json(diagnostics.report(
            s.script,
            [diagnostics.Diagnostic(
                "error", "secret-unavailable",
                f"the secret {name!r} is unavailable: {why}",
                line=line, source=s.line_text(line) or "")
             for name, line, why in denials],
            False, 3))
    else:
        sys.stderr.write(
            f"\n{len(denials)} secret(s) unavailable; the script was not "
            f"run.\n")
    return s.refuse("secret", secrets=[{"name": n, "line": ln, "why": w}
                                       for n, ln, w in denials])


def run(s: Session) -> int:
    """Everything has said yes. Set the interpreter up and let it go."""
    trace = None
    if s.opts.trace_to_file:
        try:
            trace = open(s.opts.trace_to_file, "w")  # noqa: SIM115
            trace.write(f"[frost] run {s.run_id} ({s.run_id_from})\n")
        except OSError as e:
            return unusable(f"cannot write the trace: {e}")

    interp = Interpreter(argv=s.opts.args, trace=s.opts.trace, source=s.source,
                         trace_to=trace, run_id=s.run_id,
                         keystore=s.keystore, role=s.opts.role)
    if len(s.program.modules) > 1:
        interp.install(s.program)

    for prepare in (confine_to_sandbox, attach_journal, apply_limits):
        problem = prepare(s, interp)
        if problem:
            return unusable(problem)
    return execute(s, interp, trace)


def confine_to_sandbox(s: Session, interp: Interpreter) -> str | None:
    """--sandbox. Returns what went wrong, as the next two do."""
    if not s.opts.sandbox:
        return None
    interp.sandbox, problem = open_sandbox(s.opts)
    return problem


def attach_journal(s: Session, interp: Interpreter) -> str | None:
    """--record and --replay"""
    from . import journal as J
    if s.opts.record and s.opts.replay:
        return "use --record or --replay, not both"
    if s.opts.record:
        interp.journal = J.Recorder(s.run_id, s.provenance)
    elif s.opts.replay:
        try:
            interp.journal = J.Player.load(s.opts.replay)
        except FileNotFoundError:
            return f"cannot read {s.opts.replay}"
        except (ValueError, J.Divergence) as e:
            return str(getattr(e, "msg", e))
    return None


def apply_limits(s: Session, interp: Interpreter) -> str | None:
    """Time, volume and hosts.

    A policy and a flag both apply and the tighter of the two wins, so a flag
    can narrow a site limit and never widen one.
    """
    from .audit import host_rules, volume_limits
    budgets = [r.detail for r in s.rules if r.kind == "deadline"]
    if s.opts.deadline is not None:
        budgets.append(s.opts.deadline)
    if budgets:
        interp.deadline = time.monotonic() + min(budgets)

    limits = volume_limits(s.rules)
    for which, given in (("output", s.opts.max_output),
                         ("command", s.opts.max_command),
                         ("written", s.opts.max_written)):
        if given is None:
            continue
        try:
            size = parse_size(given)
        except ValueError as e:
            return str(e)
        limits[which] = min(limits.get(which, size), size)
    interp.volume = limits

    if s.opts.enforce_hosts and s.rules:
        interp.host_rules = host_rules(s.rules)
    return None


def execute(s: Session, interp: Interpreter, trace: TextIO | None) -> int:
    """Run the script, and write down how it ended however it ended."""
    from . import journal as J
    from . import telemetry as T
    journal = interp.journal
    observer = None
    if s.events is not None:
        observer = interp.journal = T.Observer(s.events, journal)

    started_at = time.monotonic()
    outcome = 1
    try:
        outcome = attempt(s, interp, journal)
        return outcome
    finally:
        # However the run ended. A recording that only survives success is
        # useless for the case it is most wanted in: the run that failed, was
        # interrupted, or wedged is exactly the one somebody needs to read
        # afterwards, and it was the one being thrown away. The finish event
        # is on the same footing: a monitoring system that only hears about
        # runs which succeeded is monitoring the wrong half.
        if observer is not None:
            s.finish(
                outcome,
                seconds=round(time.monotonic() - started_at, 6),
                commands=observer.commands,
                command_seconds=round(observer.busy, 6),
                waited_seconds=round(observer.waited, 6),
                # The run already counts these to enforce a ceiling, so
                # reporting them costs nothing and answers the question that
                # comes before setting one: how much does this normally move?
                bytes_returned=interp.bytes_out,
                bytes_written=interp.bytes_written,
                output_limit=interp.volume.get("output"),
                written_limit=interp.volume.get("written"),
                replayed=bool(s.opts.replay),
                **T.utilisation(s.caps, observer))
        if trace is not None:
            trace.close()
        if isinstance(journal, J.Recorder):
            journal.status = outcome
            try:
                journal.save(s.opts.record, s.script, s.opts.args)
                sys.stderr.write(f"frost: recorded {len(journal.events)} "
                                 f"event(s) to {s.opts.record}\n")
            except OSError as e:
                # Never let a failure to write the record hide the failure
                # the record was about.
                sys.stderr.write(f"frost: could not write {s.opts.record}: "
                                 f"{e}\n")


def attempt(s: Session, interp: Interpreter, journal: Journal | None) -> int:
    """The run itself, with every way it can end turned into a status."""
    from . import journal as J
    try:
        status = interp.run_program(s.tree)
        left = journal.unconsumed() if isinstance(journal, J.Player) else []
        if not left:
            return status
        for event in left:
            sys.stderr.write(f"DIVERGED: the recording also did: "
                             f"{J._describe(event)}\n")
        sys.stderr.write(f"\n{len(left)} recorded effect(s) did not "
                         f"happen this time.\n")
        return 4
    except J.Divergence as e:
        where = f"{s.script}:{e.line}" if e.line else s.script
        sys.stderr.write(f"\nDIVERGED at {where}\n    {e.msg}\n\n")
        return 4
    except (VolumeExceeded, DeadlineExceeded) as e:
        report("Error", e.msg, e.line, e.hint, s.source_lines, s.script)
        # 124 is what a shell reports for a timeout, and what frost already
        # uses when one command runs too long: the same answer for the same
        # question at a different scale. Volume gets its own code because the
        # two are distinct facts about the run, and a repair loop that cannot
        # tell them apart will raise the wrong limit.
        return 125 if isinstance(e, VolumeExceeded) else 124
    except FrostError as e:
        if s.opts.json:
            e.candidates = sorted(interp.globals)
            emit_json(diagnostics.report(
                s.script, [diagnostics.from_error(e, s.source)], False, 1))
        else:
            report("Error", e.msg, e.line, e.hint, s.source_lines, s.script)
        return 1
    except KeyboardInterrupt:
        sys.stderr.write("\nfrost: interrupted\n")
        return 130
    except BrokenPipeError:
        # `frost s.frost | head` is an ordinary thing to do, and the reader
        # closing early is not an error in the script. A traceback here says
        # frost broke when the shell did exactly what it was asked.
        with contextlib.suppress(BrokenPipeError):
            sys.stdout.close()
        return 141                         # what a shell reports for SIGPIPE
    except RecursionError:
        sys.stderr.write("frost: handlers nested too deeply\n")
        return 1


# The order is the contract. Everything that only looks at the script comes
# before anything that could refuse it; every refusal comes before the
# keystore is unlocked; and nothing runs until all of them have said nothing.
PHASES: tuple[Callable[[Session], int | None], ...] = (
    lock_modules,
    check_frozen,
    record_approval,
    dump_tree,
    identify_run,
    load_site_rules,
    print_starter_policy,
    compare_with_approval,
    explain,
    open_events,
    load_policy,
    print_egress_rules,
    enforce_policy,
    enforce_ceilings,
    annotate,
    summarise_briefly,
    check_only,
    require_approval,
    unlock_secrets,
)


def proceed(s: Session) -> int:
    """Take a session through every phase, and run it if they all let it."""
    for phase in PHASES:
        status = phase(s)
        if status is not None:
            return s.finish(status)
    return s.finish(run(s))
