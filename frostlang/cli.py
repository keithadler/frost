"""Command-line driver for frost."""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import contextlib
import os
import sys
import time
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING

from . import diagnostics
from . import modules as M
from .audit import audit
from .console import emit_json, emit_sarif, paint, report, unusable
from .diagnostics import (
    collect_diagnostics,
    first_error_line,
    repair_until_stuck,
)
from .lexer import LexError
from .options import build_parser, split_argv, value_options
from .parser import ParseError, parse
from .program_audit import audit_program
from .session import Session, print_changes, proceed

if TYPE_CHECKING:
    from .modules import Program


def repair_script(opts: argparse.Namespace, source: str) -> int:
    """Apply the repairs frost is sure about.

    The loop this exists for is: generate, check, repair, re-check. That is
    only safe if a repair can never make things worse, which is what
    `repair_until_stuck` guarantees, a pass that does not move the first
    error later is thrown away rather than left on disk for a human to
    unpick.
    """
    repaired, applied = repair_until_stuck(source)

    if opts.json:
        emit_json({
            "schema": diagnostics.SCHEMA_VERSION,
            "script": opts.script,
            "ok": first_error_line(repaired) is None,
            "applied": [r.as_dict() for r in applied],
            "remaining": [d.as_dict() for d in
                          collect_diagnostics(opts.script, repaired)],
            "source": repaired,
        })
        return 0 if applied else 1

    if not applied:
        sys.stderr.write("frost: nothing to repair with confidence\n")
        for diagnostic in collect_diagnostics(opts.script, source):
            if diagnostic.repairs:
                sys.stderr.write(
                    f"  line {diagnostic.line}: {diagnostic.message}\n"
                    f"    suggestion ({diagnostic.repairs[0].confidence}): "
                    f"{diagnostic.repairs[0].text.strip()}\n")
        return 1

    if opts.write:
        with open(opts.script, "w") as fh:
            fh.write(repaired)
        print(f"repaired {opts.script} ({len(applied)} change(s))")
        for r in applied:
            print(f"  line {r.line}: {r.why}")
    else:
        sys.stdout.write(repaired)
    return 0


def format_script(opts: argparse.Namespace, source: str,
                  source_lines: list[str]) -> int:
    """Canonical layout for one file, with no reference to its imports."""
    from .formatter import format_source
    try:
        formatted = format_source(source)
    except (LexError, ParseError) as e:
        if opts.json:
            emit_json(diagnostics.report(
                opts.script, [diagnostics.from_error(e, source)], False, 2))
            return 2
        report("Syntax error", e.msg, e.line, getattr(e, "hint", None),
               source_lines, opts.script)
        sys.stderr.write("frost: refusing to format a script that does "
                         "not parse\n")
        return 2

    if opts.write:
        if formatted != source:
            with open(opts.script, "w") as fh:
                fh.write(formatted)
            print(f"formatted {opts.script}")
        else:
            print(f"{opts.script} already formatted")
    else:
        sys.stdout.write(formatted)
    return 0


EXIT_CODES = [
    (0, "ok", "the script ran and finished"),
    (1, "failed", "a command failed, or the script hit a runtime error"),
    (2, "unusable", "it did not parse, or frost was asked for something it "
                    "could not set up"),
    (3, "refused", "a policy, an import ceiling, a sandbox boundary or an "
                   "approval said no; nothing ran"),
    (4, "diverged", "a replay did not match its recording"),
    (124, "deadline", "the run passed its --deadline"),
    (125, "too much data", "the run passed a --max-output or --max-written "
                           "limit"),
    (130, "interrupted", "somebody pressed control-C"),
    (141, "pipe closed", "the reader went away, as with `| head`"),
]


def emit_exit_codes(as_json: bool) -> int:
    if as_json:
        emit_json({"schema": 1, "exit_codes": [
            {"code": c, "name": n, "meaning": m} for c, n, m in EXIT_CODES]})
        return 0
    width = max(len(n) for _, n, _ in EXIT_CODES)
    for code, name, meaning in EXIT_CODES:
        print(f"{code:>3}  {name.ljust(width)}  {meaning}")
    return 0


def emit_completion(shell: str) -> str:
    """Completion generated from the parser, not written beside it."""
    flags = " ".join(sorted(
        opt for action in build_parser()._actions
        for opt in action.option_strings))
    if shell == "zsh":
        return ("#compdef frost\n"
                "_frost() {\n"
                f"  local flags=({flags})\n"
                '  _arguments "*:file:_files -g \'*.frost\'" \\\n'
                '    "(- *)"{-h,--help}"[show help]"\n'
                "  compadd -- $flags\n"
                "}\n"
                "_frost \"$@\"\n")
    return ("_frost() {\n"
            '  local cur="${COMP_WORDS[COMP_CWORD]}"\n'
            f'  local flags="{flags}"\n'
            '  if [[ "$cur" == -* ]]; then\n'
            '    COMPREPLY=($(compgen -W "$flags" -- "$cur"))\n'
            "  else\n"
            '    COMPREPLY=($(compgen -f -X "!*.frost" -- "$cur"))\n'
            "  fi\n"
            "}\n"
            "complete -F _frost frost\n")


def init_project(args: list[str]) -> int:
    """Write a starter script and a policy that already agrees with it.

    The two together, rather than a script alone, because a policy written
    later is a policy written against a script somebody has stopped reading.
    The policy here is generated from the script that was just written, so it
    passes on the first run and every later edit is measured against something
    that was true once.

    It refuses to overwrite. `init` in a directory somebody has already worked
    in is a typo far more often than it is an instruction, and there is no
    undo for the version it would have replaced.
    """
    from . import scaffold

    folder = args[0] if args else "."
    if len(args) > 1:
        sys.stderr.write("frost: usage: frost init [folder]\n")
        return 2

    script_name, policy_name = "main.frost", "frost.policy"
    script_path = os.path.join(folder, script_name)
    policy_path = os.path.join(folder, policy_name)

    existing = [p for p in (script_path, policy_path) if os.path.exists(p)]
    if existing:
        for path in existing:
            sys.stderr.write(f"frost: {path} already exists\n")
        sys.stderr.write("  hint: init will not overwrite; move them aside "
                         "or pick an empty folder\n")
        return 2

    if folder != "." and not os.path.isdir(folder):
        try:
            os.makedirs(folder)
        except OSError as e:
            sys.stderr.write(f"frost: cannot create {folder}: {e}\n")
            return 2

    source = scaffold.starter_script(script_name, policy_name)
    try:
        with open(script_path, "w") as fh:
            fh.write(source)
        # Generated from the script just written, so the pair is consistent
        # from the first second rather than after somebody reconciles them.
        caps = audit(parse(source))
        with open(policy_path, "w") as fh:
            fh.write(scaffold.policy_for(script_name, caps))
    except OSError as e:
        sys.stderr.write(f"frost: cannot write in {folder}: {e}\n")
        return 2

    print(f"wrote {script_path}")
    print(f"wrote {policy_path}")
    print()
    print("Read what it can do:      frost --explain " + script_path)
    print("Check it against the policy:")
    print(f"  frost --check --policy {policy_path} {script_path}")
    print("Run it:                   frost " + script_path)
    return 0


def watch_script(opts: argparse.Namespace, argv: list[str]) -> int:
    """Review on every change, until interrupted.

    Polls rather than watching the filesystem, because the alternative is a
    dependency and a different one per platform, and a script being edited
    changes about as often as a person types. Errors do not end the loop: a
    file caught mid-save is the normal case, not a reason to stop.
    """
    base = [a for a in argv if a != "--watch"]
    seen = None
    print(paint(f"watching {opts.script}, control-C to stop", "note"))
    try:
        while True:
            try:
                stamp = os.path.getmtime(opts.script)
            except OSError:
                stamp = None
            if stamp != seen:
                seen = stamp
                if stamp is not None:
                    print()
                    with contextlib.suppress(SystemExit):
                        main(base)
            time.sleep(0.4)
    except KeyboardInterrupt:
        print()
        return 0


@contextlib.contextmanager
def from_git(before: str, after: str) -> Iterator[tuple[str, str] | None]:
    """Materialise `before` when it names a git revision rather than a file.

    `frost diff HEAD~1 deploy.frost` is the question a reviewer actually has,
    and it was two `git show` calls and a temporary file away. A path that
    exists on disk is always treated as a path: a file called HEAD is a file,
    and guessing otherwise would be a surprise nobody could work around.
    """
    import subprocess
    import tempfile

    if os.path.exists(before):
        yield before, after
        return

    revision, _, path = before.partition(":")
    target = path or after
    try:
        blob = subprocess.run(
            ["git", "show", f"{revision}:./{target}"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        sys.stderr.write(f"frost: cannot run git: {e}\n")
        yield None
        return
    if blob.returncode != 0:
        sys.stderr.write(
            f"frost: {before!r} is neither a file nor a revision of "
            f"{target!r}\n")
        detail = blob.stderr.strip().splitlines()
        if detail:
            sys.stderr.write(f"  git said: {detail[0]}\n")
        yield None
        return

    holder = tempfile.NamedTemporaryFile(  # noqa: SIM115
        "w", suffix=os.path.basename(target), delete=False)
    try:
        holder.write(blob.stdout)
        holder.close()
        yield holder.name, after
    finally:
        os.unlink(holder.name)


def review_folder(opts: argparse.Namespace, argv: list[str]) -> int:
    """Every .frost file under a folder, reviewed one at a time.

    The worst exit code wins, so a folder with one dangerous script fails the
    way that script would on its own. Sorted, because a review that changes
    order between runs is a diff nobody can read.
    """
    scripts = []
    for folder, _, names in os.walk(opts.script):
        for name in sorted(names):
            if name.endswith(".frost"):
                scripts.append(os.path.join(folder, name))
    scripts.sort()

    if not scripts:
        sys.stderr.write(f"frost: no .frost files under {opts.script}\n")
        return 2

    worst = 0
    base = [a for a in argv if a != opts.script]
    for path in scripts:
        if not opts.json and not opts.sarif and len(scripts) > 1:
            print(paint(f"== {path}", "path"))
        outcome = main(base + [path])
        worst = max(worst, outcome)
        if not opts.json and not opts.sarif and path != scripts[-1]:
            print()
    return worst


def diff_scripts(before: str, after: str) -> int:
    """What changed in what two scripts may do.

    The same comparison `--against` makes with an approval, pointed at two
    files instead. A reviewer looking at a change wants this and should not
    have to record an approval first to get it.
    """
    from . import baseline as B

    sets = {}
    for label, path in (("before", before), ("after", after)):
        try:
            program = M.load(path)
        except (LexError, ParseError) as e:
            sys.stderr.write(f"frost: {path} does not parse: {e.msg}\n")
            return 2
        except M.ModuleError as e:
            sys.stderr.write(f"frost: {path}: {e.msg}\n")
            return 2
        sets[label] = B.capability_set(audit_program(program).merged)

    gained, lost = print_changes(sets["before"], sets["after"])
    if not gained and not lost:
        print("unchanged: both can do exactly the same things.")
    # Widening is the answer CI acts on, exactly as it is for an approval.
    return 3 if gained else 0


# ---------------------------------------------------------------- subcommands
#
# Checked before the main parser, so their own arguments cannot collide with
# the flags for running a script.

def run_diff(args: list[str]) -> int:
    """`frost diff a b` compares what two scripts may do."""
    if len(args) != 2:
        sys.stderr.write("frost: usage: frost diff <before.frost> "
                         "<after.frost>\n")
        return 2
    with from_git(*args) as pair:
        return 2 if pair is None else diff_scripts(*pair)


def run_mcp(args: list[str]) -> int:
    """`frost mcp` serves the review tools to an agent over stdio.

    It reads and reports and cannot run a script, which is the design rather
    than a gap: a server that executes on request moves the decision to run
    back to the machine, and the point of frost is that it sits with a person.
    """
    from .mcp import serve
    return serve()


def run_context(args: list[str]) -> int:
    """`frost context` prints what a model needs in order to write frost.

    The language reference argues a case at thousands of lines; this states
    the forms and the reserved words, which is what fits in a context window.
    """
    from .context import model_context
    sys.stdout.write(model_context())
    return 0


def run_keystore(args: list[str]) -> int:
    """`frost keystore ...` administers a keystore, and runs no script."""
    from .keystore_cli import main as keystore_main
    return keystore_main(args)


SUBCOMMANDS: dict[str, Callable[[list[str]], int]] = {
    "diff": run_diff,
    "init": init_project,
    "mcp": run_mcp,
    "context": run_context,
    "keystore": run_keystore,
}


# -------------------------------------------------- questions about frost itself

def create_approver_key(path: str) -> int:
    from . import signing
    try:
        private, public = signing.generate()
        signing.write_key(path, private)
    except signing.SigningError as e:
        return unusable(e.msg, e.hint)
    print(f"wrote {path} (keep it; it is the private half)")
    print(f"public key: {public}")
    print(f'Name it in a policy:  require an approval signed by "{public}"')
    return 0


def answer_without_a_script(opts: argparse.Namespace,
                            automated: bool) -> int | None:
    """The options that need no script, or None when one is needed after all.

    Each is a question about frost, not about anything it was asked to run.
    """
    if automated:
        blocked = [name for flag, name in
                   ((opts.approve, "--approve"),
                    (opts.ignore_approval, "--ignore-approval")) if flag]
        if blocked:
            sys.stderr.write(
                f"frost: {', '.join(blocked)} cannot be used in an automated "
                f"run.\n"
                f"  An unattended loop that can approve is a loop that "
                f"approves its own\n"
                f"  capability escalation. A person decides this one.\n")
            return 2
    if opts.new_approver_key:
        return create_approver_key(opts.new_approver_key)
    if opts.exit_codes:
        return emit_exit_codes(opts.json)
    if opts.completion:
        sys.stdout.write(emit_completion(opts.completion))
        return 0
    if opts.try_mode:
        from .repl import main as repl_main
        return repl_main(opts.script)
    return None


# --------------------------------------------------------- reading the script

def read_standard_input(opts: argparse.Namespace) -> str | None:
    """A buffer that is not on disk yet: an editor, a pipe, an agent holding
    text it has just written. The analysis never needed a file, which the MCP
    server already demonstrates.
    """
    source = sys.stdin.read()
    opts.script = "<stdin>"
    if opts.write:
        # There is no file to write back to, and opening "<stdin>" for
        # writing made one by that name in the working directory.
        unusable("--write needs a file, and this script came from standard "
                 "input",
                 hint="drop --write and the result goes to standard output")
        return None
    if not any((opts.check, opts.explain, opts.fmt, opts.ast,
                opts.brief, opts.policy_from)):
        unusable("reading a script from standard input is for review.",
                 hint="a script that runs wants its own standard input, and "
                      "it cannot have both")
        return None
    return source


def read_script(opts: argparse.Namespace) -> str | None:
    """The script's text, or None once the reason it is missing is printed."""
    try:
        with open(opts.script) as fh:
            return fh.read()
    except OSError as e:
        unusable(f"cannot read {opts.script}: {e}")
    except UnicodeDecodeError as e:
        unusable(f"{opts.script} is not UTF-8 text: {e.reason} at byte "
                 f"{e.start}",
                 hint="frost scripts are UTF-8; convert it with iconv")
    return None


def load_program(opts: argparse.Namespace, source: str,
                 from_stdin: bool) -> Program | None:
    """The whole closure, read once, or None once the reason is printed.

    Everything after this audits and runs these same bytes; nothing re-opens a
    module later.
    """
    try:
        return M.load(opts.script, source=source if from_stdin else None)
    except (LexError, ParseError) as e:
        if opts.sarif:
            # A syntax error is the finding most worth annotating on a diff,
            # so this cannot wait until after the script has parsed.
            emit_sarif(opts.script, [diagnostics.from_error(e, source)])
        elif opts.json:
            emit_json(diagnostics.report(
                opts.script, [diagnostics.from_error(e, source)], False, 2))
        else:
            report("Syntax error", e.msg, e.line, getattr(e, "hint", None),
                   source.splitlines(), opts.script)
    except M.ModuleError as e:
        # Fail closed. A manifest built from a partial closure would be a
        # manifest with a hole in it, which is the one output that actively
        # misleads a reviewer.
        if opts.json:
            emit_json(diagnostics.report(
                opts.script,
                [diagnostics.Diagnostic("error", "module-error", e.msg,
                                        line=e.line, hint=e.hint or "")],
                False, 2))
        else:
            report("Module error", e.msg, e.line, e.hint,
                   source.splitlines(), opts.script)
    return None


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] in SUBCOMMANDS:
        return SUBCOMMANDS[raw[0]](raw[1:])

    ap = build_parser()
    own, script_args = split_argv(raw, value_options(ap))
    opts = ap.parse_args(own)
    opts.args = script_args
    automated = opts.automated or os.environ.get("FROST_AUTOMATED") == "1"

    status = answer_without_a_script(opts, automated)
    if status is not None:
        return status
    if not opts.script:
        ap.print_help()
        return 2

    # Watching is a loop around the review, not a mode inside it. Everything
    # below stays exactly as it is when run once, which is what keeps the
    # thing being watched the same thing CI runs.
    if opts.watch:
        return watch_script(opts, raw)

    # A folder of scripts, for the repository that has more than one. Review
    # only: running a directory means nothing, and guessing which script was
    # meant is worse than refusing.
    if os.path.isdir(opts.script):
        if any((opts.check, opts.explain, opts.fmt, opts.policy_from)):
            return review_folder(opts, raw)
        return unusable(f"{opts.script} is a folder.",
                        hint="--check, --explain or --format take a folder; "
                             "running one does not")

    from_stdin = opts.script == "-"
    source = read_standard_input(opts) if from_stdin else read_script(opts)
    if source is None:
        return 2

    if opts.repair:
        return repair_script(opts, source)
    # Before the modules load: laying out one file is a lexical job, and
    # somebody fixing a broken import should still be able to format it.
    if opts.fmt:
        return format_script(opts, source, source.splitlines())

    program = load_program(opts, source, from_stdin)
    if program is None:
        return 2

    return proceed(Session(opts, source, program, automated))


if __name__ == "__main__":
    sys.exit(main())
