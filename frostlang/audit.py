"""Static analysis over a frost script, before it runs.

Because a frost script is parsed rather than string-substituted, everything it
can do is visible in the tree. That makes two things possible that a shell
script cannot offer:

  * a capability manifest, a plain reading of what the script will touch
  * policy enforcement, rules checked before a single process is spawned

Both work on literals only. A program name or path built at runtime is reported
as unknown rather than guessed at, because a manifest that quietly omits things
is worse than no manifest.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple, TypeAlias, overload

from . import ast as A
from .parser import TIME_UNITS

if TYPE_CHECKING:
    from .sandbox import Boundary



@dataclass
class Command:
    program: str | None        # None when built at runtime
    args: list[str | None]
    line: int
    checked: bool
    timeout: bool
    in_pipe: bool = False
    result_examined: bool = False
    stdin: bool = False           # text is fed to it with `reading`
    folder: str | None = None  # `in folder`; None means the script's own
    # The deadline in seconds when it is a literal, so a policy can bound it.
    # None means either no timeout at all, or one computed at runtime.
    timeout_seconds: float | None = None


@dataclass
class Capabilities:
    commands: list[Command] = field(default_factory=list)
    # (path, line), here and for writes, deletes and folder changes. A path
    # of None was built at runtime.
    reads: list[tuple[str | None, int]] = field(default_factory=list)
    writes: list[tuple[str | None, int]] = field(default_factory=list)
    deletes: list[tuple[str | None, int]] = field(default_factory=list)
    # (name, line)
    env_reads: list[tuple[str | None, int]] = field(default_factory=list)
    env_writes: list[tuple[str | None, int]] = field(default_factory=list)
    folder_changes: list[tuple[str | None, int]] = field(default_factory=list)
    # (name, source, line): source is keystore | environment | file
    secret_reads: list[tuple[str | None, str, int]] = field(default_factory=list)
    # (where, program-or-None, line): where the plaintext leaves the process
    secret_releases: list[tuple[str, str | None, int]] = field(default_factory=list)
    cleanups: list[int] = field(default_factory=list)       # ensure block lines
    exit_codes: list[tuple[str | None, int]] = field(default_factory=list)
    handlers: list[str] = field(default_factory=list)
    # (seconds|None, line, repeats): repeats when the wait is inside a loop
    # (host, line): where the script reaches. RUNTIME_HOST when a network
    # command's destination is not a literal, because a destination nobody can
    # read ahead of time is still a destination.
    reaches: list[tuple[str, int]] = field(default_factory=list)
    # (line, kind, escapable) for every loop that can run forever. A loop is
    # not a capability, which is exactly why it went unreported: it touches
    # nothing, so a script that never terminates read as "does nothing
    # observable" and a clean verdict.
    loops: list[tuple[int, str, bool]] = field(default_factory=list)
    # (line, kind, name) for code that cannot run. Per file, because
    # unreachability is.
    dead: list[tuple[int, str, str]] = field(default_factory=list)
    # Raw sets rather than findings, because "defined here, called there" is
    # normal across an import and only answerable once the whole program is
    # in view. Merging findings would have reported every handler a module
    # exports as unused, which is what it did.
    handlers_defined: list[tuple[str, int]] = field(default_factory=list)
    handlers_called: list[str] = field(default_factory=list)
    names_written: list[tuple[str, int]] = field(default_factory=list)
    names_read: list[str] = field(default_factory=list)
    waits: list[tuple[float | None, int, bool]] = field(default_factory=list)
    # (what, line): what a program is given beyond its name, in the words a
    # manifest uses. See `handed_paths` for which arguments count.
    arguments: list[tuple[str, int]] = field(default_factory=list)
    # (path, program, line) for the ones that usually hold keys or tokens.
    credential_arguments: list[tuple[str, str, int]] = field(
        default_factory=list)
    dynamic: int = 0              # count of runtime-built names
    # (line, [literal fragments]) for every path expression, so a sensitive
    # tail hidden behind a variable prefix is still visible.
    read_fragments: list[tuple[int, list[str]]] = field(default_factory=list)
    write_fragments: list[tuple[int, list[str]]] = field(default_factory=list)


RUNTIME_HOST = "(destination built at runtime)"

# The tail of every allow-list refusal that names a real subject. The repair
# report keys off it to decide whether it can offer a widened list at all: a
# subject that does not exist until the script runs cannot be added to one,
# and the first version of that check looked for the RUNTIME_HOST sentinel in
# prose that never contained it, so it offered to allow-list the phrase
# "a destination built at runtime". Shared here so the two cannot drift again.
NOT_IN_ALLOW_LIST = "which is not in the allow-list"

# Sound rather than clever. A scheme, or an scp-style `user@host:path`, is
# unambiguously a destination; a bare `example.com` is indistinguishable from
# a filename, and guessing would put invented hosts in a manifest people are
# meant to trust. Where nothing can be read, the destination is reported as
# unknowable instead of omitted, omitting it would understate.
_URL = re.compile(r"^[a-z][a-z0-9+.\-]*://(?:[^/@\s]*@)?([^/:?#\s]+)",
                  re.IGNORECASE)
_SCP = re.compile(r"^(?:[^@/\s]+@)([^:/\s]+):", re.IGNORECASE)


# A host is settled once the authority is closed inside a literal: in
# `"https://api.github.com/repos/" & repo` nothing after the slash can move
# it. Without the terminator, `"https://" & host`: it genuinely is unknown.
_URL_PREFIX = re.compile(
    r"[a-z][a-z0-9+.\-]*://(?:[^/@\s]*@)?([^/:?#\s]+)[/:?#]", re.IGNORECASE)


@overload
def program_name(program: str) -> str: ...
@overload
def program_name(program: None) -> None: ...
@overload
def program_name(program: str | None) -> str | None: ...
def program_name(program: str | None) -> str | None:
    """The program a path names: `/usr/bin/sudo` is sudo.

    Everything that asks "is this sudo" or "is this curl" asks it of this.
    Comparing the text as written let `run "/usr/bin/sudo"` past every danger
    finding and every `forbid running "sudo"`, while the runtime, which checks
    hosts on the basename, already knew better.

    None stays None. A name built at runtime is not the empty name, and the
    caution for it depends on telling them apart.
    """
    return program.rsplit("/", 1)[-1] if program else program


def names_program(program: str | None, pattern: str) -> bool:
    """Whether a rule about `pattern` covers `program`, as written or by name.

    For rules that forbid: matching more is the safe direction. An allow-list
    must not use this, or allowing "git" would admit "/tmp/anything/git".
    """
    if not program:
        return False
    return (fnmatch.fnmatchcase(program, pattern)
            or fnmatch.fnmatchcase(program_name(program), pattern))


# Every argument curl or wget is given in a destination's position is a
# destination, scheme or not: `curl evil.example/x` fetches it. These are the
# options whose next argument is a value instead, `-o out.json` above all. An
# option missing from here makes its value look like a destination nobody can
# read, which overstates; that is the safe direction.
VALUE_OPTIONS = {
    "curl": {
        "-o", "--output", "-d", "--data", "--data-raw", "--data-binary",
        "--data-urlencode", "-H", "--header", "-u", "--user", "-X",
        "--request", "-A", "--user-agent", "-e", "--referer", "-b",
        "--cookie", "-c", "--cookie-jar", "-T", "--upload-file", "-F",
        "--form", "-m", "--max-time", "--connect-timeout", "--retry",
        "--retry-delay", "--retry-max-time", "-w", "--write-out", "--cacert",
        "--capath", "-E", "--cert", "--key", "-K", "--config", "-r", "--range",
        "-z", "--time-cond", "-D", "--dump-header", "--output-dir",
        "--limit-rate", "-C", "--continue-at", "--max-filesize",
        "--max-redirs", "-Y", "--speed-limit", "-y", "--speed-time",
    },
    "wget": {
        "-O", "--output-document", "-o", "--output-file", "-a",
        "--append-output", "-P", "--directory-prefix", "--header", "-U",
        "--user-agent", "-t", "--tries", "-T", "--timeout", "--post-data",
        "--post-file", "--user", "--password", "-e", "--execute", "-i",
        "--input-file", "--ca-certificate", "--certificate",
        "--private-key", "-w", "--wait", "-Q", "--quota", "--limit-rate",
    },
}


def _takes_value(arg: str, options: set[str]) -> bool:
    if arg in options:
        return True
    # -sSo out.json: bundled short flags, the last of which takes a value.
    return (len(arg) > 2 and arg[0] == "-" and arg[1] != "-"
            and "=" not in arg and f"-{arg[-1]}" in options)


def unread_destination(program: str | None, args: Sequence[str | None],
                       arg_nodes: Sequence[A.Node] = (),
                       sets: dict[str, list[str]] | None = None) -> bool:
    """Whether curl or wget is given a destination whose host cannot be read.

    A literal URL names its host. Anything else in a destination's position,
    a bare `evil.example/x` or a value built at runtime, is a destination too,
    and one that cannot be shown to be anywhere in particular. Its host is not
    guessed at: a manifest that invents hosts is not one to trust. It is
    reported as unreadable, which a `require reaching only` refuses.
    """
    options = VALUE_OPTIONS.get(program_name(program) or "")
    if options is None:
        return False
    skip = False
    for i, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if arg is not None and arg.startswith("-"):
            skip = _takes_value(arg, options)
            continue
        if arg is not None:
            values = [arg]
        else:
            node = arg_nodes[i] if i < len(arg_nodes) else None
            if sets and isinstance(node, A.Var) and sets.get(node.name):
                values = list(sets[node.name])
            elif node is not None and any(
                    _URL_PREFIX.search(f) for f in literal_fragments(node)):
                continue                    # a join whose host is settled
            else:
                return True
        if not all(v and (_URL.match(v) or _SCP.match(v)) for v in values):
            return True
    return False


def hosts_in(command: Command, arg_nodes: Sequence[A.Node] = (),
             sets: dict[str, list[str]] | None = None) -> list[str]:
    """Every host a command's arguments name, literal or not.

    Three ways a destination is knowable, in decreasing order of obviousness:
    the whole argument is a literal URL; the argument is built by joining, and
    a literal fragment closes the authority; or the argument is a name whose
    every definition is a literal.

    Reporting only the first was calling `run "curl" with ("https://api.
    github.com/repos/" & repo)` an unknowable destination, which is not
    honesty, it is a manifest declining to read what is in front of it.

    Fragments over-approximate: a literal that looks like a URL is reported
    even when concatenation might have put something in front of it. That is
    the safe direction. A manifest may overstate a risk and must never
    understate one.
    """
    found = []

    def note(text: str | None) -> None:
        if not text:
            return
        match = _URL.match(text) or _SCP.match(text)
        if match:
            host = match.group(1).lower()
            if host not in found:
                found.append(host)

    for arg in command.args:
        note(arg)

    for node in arg_nodes:
        for fragment in literal_fragments(node):
            for match in _URL_PREFIX.finditer(fragment):
                host = match.group(1).lower()
                if host not in found:
                    found.append(host)
        if sets and isinstance(node, A.Var):
            for value in sets.get(node.name, ()):
                note(value)
    return found


def literal(node: A.Node, known: dict[str, str] | None = None) -> str | None:
    """The literal text of a node, or None if it is computed at runtime.

    `known` maps names proved to hold a single literal, so a program or path
    assembled from constants resolves instead of being reported as unknowable.
    """
    if isinstance(node, A.Lit):
        return str(node.value)
    if known and isinstance(node, (A.Var, A.GlobalRef)):
        return known.get(node.name)
    if isinstance(node, A.BinOp) and node.op in ("&", "&&"):
        left = literal(node.left, known)
        right = literal(node.right, known)
        if left is not None and right is not None:
            return left + ("" if node.op == "&" else " ") + right
    return None


def literal_number(node: A.Node) -> float | None:
    """The numeric value of an expression made only of literals, else None.

    A timeout reaches the tree already scaled, `within 2 minutes` parses as
    2 * 60, so a policy bound expressed in any unit can be compared against a
    script written in any other, without running anything.
    """
    if isinstance(node, A.Lit):
        if isinstance(node.value, bool) or not isinstance(
                node.value, (int, float)):
            return None
        return float(node.value)
    if isinstance(node, A.UnaryOp) and node.op == "-":
        inner = literal_number(node.operand)
        return None if inner is None else -inner
    if isinstance(node, A.BinOp):
        left = literal_number(node.left)
        right = literal_number(node.right)
        if left is None or right is None:
            return None
        if node.op == "+":
            return left + right
        if node.op == "-":
            return left - right
        if node.op == "*":
            return left * right
        if node.op == "/":
            return left / right if right else None
        if node.op == "^":
            try:
                return float(left ** right)
            except (OverflowError, ValueError):
                return None
    return None


LOOPS = (A.RepeatTimes, A.RepeatWith, A.RepeatForEach, A.RepeatWhile,
         A.RepeatForever)


def _follow_assignments(stmts: list[A.Node], note: Callable[[str, A.Node], None],
                        poison: Callable[[str], None]) -> None:
    """Report every definition of a name: `note` a plain one, `poison` others.

    An append changes the value, and an assignment inside a loop may run many
    times with different results, so neither can be read off the page.
    """
    def visit(node: A.Node, in_loop: bool) -> None:
        if isinstance(node, A.Put) and isinstance(
                node.target, (A.VarTarget, A.GlobalTarget)):
            if node.mode != "into" or in_loop:
                poison(node.target.name)
            else:
                note(node.target.name, node.expr)
        elif isinstance(node, (A.Arith, A.Replace)):
            poison(node.target.name)
        elif isinstance(node, (A.RepeatWith, A.RepeatForEach)):
            poison(node.var)
        elif isinstance(node, A.HandlerDef):
            for parameter in node.params:
                poison(parameter)
        in_loop = in_loop or isinstance(node, LOOPS)
        for child in A.children(node):
            visit(child, in_loop)

    for stmt in stmts:
        visit(stmt, False)


def constants(stmts: list[A.Node]) -> dict[str, str]:
    """Names whose value is the same literal everywhere, or nothing.

    `put "ls" into tool` then `run tool` is knowable, and reporting it as
    "built at runtime" understates the manifest as badly as guessing would
    overstate it. But the analysis only ever claims a value it is certain of,
    so the rule is deliberately blunt: a name is a constant when every
    definition of it anywhere in the file is the *same* literal, and it is
    never mutated afterwards.

    Anything else: two different literals, an append, an arithmetic
    statement, a loop variable, a handler parameter, a value that came from a
    command, makes the name unknown. Unknown is the safe answer, and the
    manifest already knows how to say it.
    """
    values: dict[str, str] = {}          # name -> literal text
    poisoned: set[str] = set()     # names that cannot be trusted

    def poison(name: str) -> None:
        poisoned.add(name)
        values.pop(name, None)

    def note(name: str, expr: A.Node) -> None:
        if name in poisoned:
            return
        text = literal(expr)
        if text is None or (name in values and values[name] != text):
            poison(name)
            return
        values[name] = text

    _follow_assignments(stmts, note, poison)
    return {name: text for name, text in values.items()
            if name not in poisoned}


SECRET_NODES = (A.SecretRef, A.SecretEnvRef, A.SecretFileRef)


def constant_sets(stmts: list[A.Node]) -> dict[str, list[str]]:
    """Names whose every definition is a literal, as the set of those literals.

    `constants()` gives up when a name is assigned two different literals,
    because it answers "what is this value". This answers a weaker and more
    useful question: "what could it be". A branch that picks one of two hosts
    is two known hosts, and reporting that as unknowable throws away the whole
    manifest entry for the sake of a distinction nobody reading it cares about.
    """
    values: dict[str, list[str]] = {}
    poisoned: set[str] = set()

    def poison(name: str) -> None:
        poisoned.add(name)
        values.pop(name, None)

    def note(name: str, expr: A.Node) -> None:
        if name in poisoned:
            return
        text = literal(expr)
        if text is None:
            poison(name)
            return
        values.setdefault(name, [])
        if text not in values[name]:
            values[name].append(text)

    _follow_assignments(stmts, note, poison)
    return {name: sorted(v) for name, v in values.items() if v}


TERMINATORS = ("Quit", "Return", "ExitRepeat", "NextRepeat")


class DeadCode(NamedTuple):
    dead: list[tuple[int, str, str]]              # (line, kind, what)
    handlers_defined: list[tuple[str, int]]
    names_called: list[str]
    names_written: list[tuple[str, int]]
    names_read: list[str]


def dead_code(stmts: list[A.Node]) -> DeadCode:
    """Everything in a tree that cannot run, or is never used.

    Three separate questions, all decidable from the text:

    **Unreachable.** Statements after a `quit`, `return`, `exit repeat` or
    `next repeat` in the same block. The author believed something would run
    that cannot.

    **Never called.** A handler defined and called nowhere. Across a program
    the sets are unioned, so a handler a module exports and the entry script
    calls is used; one named by an import and never called is not, and that
    is worth saying.

    **Never read.** A name assigned and never read anywhere in the file. Any
    read counts, wherever it is, because a conservative answer here is worth
    more than a precise one that occasionally accuses working code.

    This exists because the shape of a script written by a machine is
    distinctive. Invented helpers, branches after a return, variables computed
    and dropped: each is individually harmless and collectively the clearest
    sign that the thing on the page is not what anyone intended.
    """
    found: list[tuple[int, str, str]] = []
    defined: dict[str, int] = {}
    called: set[str] = set()
    written: dict[str, int] = {}
    read: set[str] = set()

    for node in A.walk(stmts):
        if isinstance(node, (A.Var, A.GlobalRef)):
            read.add(node.name)
        elif isinstance(node, (A.Arith, A.Replace)):
            # `add 1 to n` and `replace ... in n` read the current value
            # before writing it. Counting only Var nodes called every counter
            # in the language unused, which is the shape of false positive
            # that gets a check switched off in a week.
            read.add(node.target.name)
        elif isinstance(node, A.Put) and node.mode in ("before", "after") \
                and isinstance(node.target, (A.VarTarget, A.GlobalTarget)):
            read.add(node.target.name)        # appending reads what is there
        elif isinstance(node, A.FieldTarget):
            read.add(getattr(node.source, "name", ""))
        elif isinstance(node, (A.FuncCall, A.Call)):
            called.add(node.name)

    def walk(block: list[A.Node]) -> None:
        stopped = None
        for node in block:
            name = type(node).__name__
            if stopped is not None:
                found.append((getattr(node, "line", 0), "unreachable",
                              stopped))
                stopped = None          # one report per block, not per line
            if name in TERMINATORS:
                stopped = name.lower()
            if isinstance(node, A.HandlerDef):
                defined[node.name] = node.line
            if isinstance(node, A.Put) and isinstance(
                    node.target, (A.VarTarget, A.GlobalTarget)):
                written.setdefault(node.target.name, node.line)
            for inner in A.blocks(node):
                walk(inner)

    walk(stmts)
    return DeadCode(
        dead=sorted(found),
        handlers_defined=sorted(defined.items(), key=lambda kv: kv[1]),
        names_called=sorted(called),
        names_written=sorted(written.items(), key=lambda kv: kv[1]),
        names_read=sorted(read))


def _can_escape(block: list[A.Node]) -> bool:
    """Whether anything in a loop body could end it.

    Presence, not reachability: an `exit repeat` behind a condition that never
    fires still counts. That understates the problem and never overstates it,
    which is the right way round for a check that would otherwise flag working
    code and be switched off.

    A handler called from the body might `quit`, and this cannot see that. It
    is a warning rather than a refusal for that reason.
    """
    return any(isinstance(node, (A.ExitRepeat, A.Quit, A.Return))
               for node in A.walk(block))


def secret_sources(node: A.Node) -> list[A.Node]:
    """Every secret-producing node anywhere in an expression."""
    return [n for n in A.walk(node) if isinstance(n, SECRET_NODES)]


def names_in(node: A.Node) -> set[str]:
    """Every variable an expression reads."""
    return {n.name for n in A.walk(node) if isinstance(n, (A.Var, A.GlobalRef))}


def tainted_names(stmts: list[A.Node]) -> set[str]:
    """Variables that hold a secret, following assignment.

    `put the secret "x" into password` then `run "psql" with password` has to
    be reported as a release, or the manifest would only ever catch the case
    where somebody inlined the secret at the call site, which is the case
    nobody writes. Repeated to a fixed point so taint flows through a chain
    of assignments.

    This is a static approximation and says so: it follows names, not values,
    and does not attempt to be a proof.
    """
    tainted: set[str] = set()
    pairs = [(n.target.name, n.expr) for n in A.walk(stmts)
             if isinstance(n, A.Put)
             and isinstance(n.target, (A.VarTarget, A.GlobalTarget))]

    for _ in range(len(pairs) + 1):          # to a fixed point
        grew = False
        for name, expr in pairs:
            if name in tainted:
                continue
            if secret_sources(expr) or (names_in(expr) & tainted):
                tainted.add(name)
                grew = True
        if not grew:
            break
    return tainted


def carries_secret(node: A.Node, tainted: set[str]) -> bool:
    """Does this expression carry a secret, directly or through a name?"""
    return bool(secret_sources(node) or names_in(node) & tainted)


def literal_fragments(node: A.Node) -> list[str]:
    """Every literal string anywhere in an expression.

    `home & "/.ssh/id_rsa"` has no whole-string literal, but the fragment
    "/.ssh/id_rsa" is right there in the tree. Secret-path detection works on
    fragments, so a path assembled at runtime cannot hide a known-sensitive
    tail behind a variable prefix.
    """
    return [n.value for n in A.walk(node)
            if isinstance(n, A.Lit) and isinstance(n.value, str)]


# ------------------------------------------------- what a program is handed

# Stands for the part of an argument nobody can read ahead of time. The same
# words the approval file uses for a path or a name in that position.
RUNTIME_PART = "(built at runtime)"
RUNTIME_ARGUMENT = "an argument built at runtime"
RUNTIME_FOLDER = "a working folder built at runtime"

# How many texts one argument may stand for before it is called unreadable,
# how long one may be, and how many names one may pass through. Branches
# multiply through a join and `put x & x into y` doubles at each step, so
# without these a short script could make its own review never finish.
MOST_READINGS = 32
LONGEST_READING = 10_000
MOST_NAMES = 50

# Where a path starts inside an argument. Programs spell "read this file" as
# `@path`, `--file=path`, `field=@path`, `-Tpath` and `file://path`, and a
# check that only knew the bare form would be passed by any of the others.
_HANDED_PATH = re.compile(
    r"^(?:-[A-Za-z]+|(?:-{0,2}[\w.\-]+)?[=:@<]+|file://)?"
    r"(?=[/~]|\.\.(?:/|$)|\(built at runtime\))")

_ANY_SCHEME = re.compile(r"^(?!file:)[a-z][a-z0-9+.\-]*://", re.IGNORECASE)

# Places a program is pointed at to discard or pass on output, not to touch.
NOWHERE = {"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"}

# Flags that make the next argument a program rather than a value, beside the
# `-c` that shell_escapes looks for.
INLINE_CODE = {"perl": {"-e", "-E"}, "ruby": {"-e"},
               "node": {"-e", "-p", "--eval", "--print"},
               "osascript": {"-e"}}

# Options naming the key a program signs in with. The key is used, not sent,
# and `ssh -i ~/.ssh/deploy` is how a careful script is written.
IDENTITY_OPTIONS = {
    "ssh": {"-i", "-o", "-F"}, "scp": {"-i", "-o", "-F"},
    "sftp": {"-i", "-o", "-F"},
    "curl": {"--key", "--cert", "-E", "--cacert", "--capath", "-n",
             "--netrc-file"},
    "wget": {"--private-key", "--certificate", "--ca-certificate"},
}

# Programs that are pointed at a file without passing on what is in it.
HANDLES_WITHOUT_READING = {"chmod", "chown", "chgrp", "ls", "mkdir", "rm",
                           "rmdir", "ssh-add", "ssh-keygen", "stat", "test",
                           "touch"}


def definitions(stmts: list[A.Node]) -> dict[str, list[A.Node]]:
    """Every expression a name may take its value from, in this file.

    Broader than `constant_sets`, which has to be certain. This is asked what
    a name *could* hold, so a loop variable stands for whatever it is drawn
    from and a parameter for whatever the handler is called with.
    """
    found: dict[str, list[A.Node]] = {}
    handlers: dict[str, A.HandlerDef] = {}
    collect_handlers(stmts, handlers)
    for node in A.walk(stmts):
        if isinstance(node, A.Put) and isinstance(
                node.target, (A.VarTarget, A.GlobalTarget)):
            found.setdefault(node.target.name, []).append(node.expr)
        elif isinstance(node, A.RepeatForEach):
            found.setdefault(node.var, []).append(node.source)
        elif isinstance(node, (A.Call, A.FuncCall)) and node.name in handlers:
            for name, given in zip(handlers[node.name].params, node.args,
                                   strict=False):
                found.setdefault(name, []).append(given)
    return found


def readings(node: A.Node, defined: dict[str, list[A.Node]],
             settled: dict[str, list[str]],
             following: frozenset[str] = frozenset()) -> list[str]:
    """The texts an argument may be, with RUNTIME_PART for what is unknown.

    `home & "/.ssh"` reads as "(built at runtime)/.ssh", through a variable
    or not. Anything that is neither text, a name nor a join is unknown, and
    the readable texts inside it are listed too: a path does not stop being
    in the script because `the trimmed` was written in front of it.

    `settled` keeps the answer for each name, so that one used many times is
    followed once.
    """
    if isinstance(node, A.Lit):
        return [str(node.value)]
    if isinstance(node, (A.EnvRef, A.FileRef, *SECRET_NODES)):
        # Recorded elsewhere, by name. The name is not the value: `file "x"`
        # hands over what is in x, and the manifest already says x is read.
        return [RUNTIME_PART]
    if isinstance(node, A.UnaryOp) or (isinstance(node, A.BinOp)
                                       and node.op not in ("&", "&&")):
        return ["(a number)"]             # or true or false: never a path
    if isinstance(node, (A.Var, A.GlobalRef)):
        if node.name in settled:
            return settled[node.name]
        if (node.name in following or node.name not in defined
                or len(following) >= MOST_NAMES):
            return [RUNTIME_PART]
        inner = following | {node.name}
        found = [text for expr in defined[node.name]
                 for text in readings(expr, defined, settled, inner)]
    elif isinstance(node, A.BinOp):
        between = "" if node.op == "&" else " "
        lefts = readings(node.left, defined, settled, following)
        rights = readings(node.right, defined, settled, following)
        if len(lefts) * len(rights) > MOST_READINGS:
            return [RUNTIME_PART]
        found = [a + between + b for a in lefts for b in rights]
    else:
        found = [RUNTIME_PART] + [
            text for child in A.children(node)
            for text in readings(child, defined, settled, following)]
    found = list(dict.fromkeys(
        text if len(text) <= LONGEST_READING else RUNTIME_PART
        for text in found))
    if len(found) > MOST_READINGS:
        found = [RUNTIME_PART]
    if isinstance(node, (A.Var, A.GlobalRef)):
        settled[node.name] = found
    return found


def names_credentials(path: str) -> bool:
    """Whether a path is, or is inside, a place that holds keys or tokens.

    The folder counts as well as what is in it, because `tar` is handed
    `~/.ssh` and not each key. A bare word such as `credentials` does not: it
    is as likely to be a subcommand.
    """
    for part in re.split("[:,]", path):   # `docker -v ~/.ssh:/keys`
        if part.isalpha() or part.endswith((".pub", "/known_hosts")):
            continue
        rooted = part if part.startswith("/") else "/" + part
        if any(fnmatch.fnmatchcase(text, pattern)
               for text in (rooted, rooted.rstrip("/") + "/")
               for pattern in SECRET_PATHS):
            return True
    return False


def handed_path(text: str) -> str | None:
    """The path an argument names, when it is one worth a person's attention.

    That is a path outside the script's own folder, or one that usually holds
    credentials wherever it is. A relative path is left out on purpose: it
    looks like any other word, and recording every word would make each edit
    a re-approval, which teaches people to approve without reading.

    RUNTIME_PART comes back for an argument that could be any path at all.
    What follows an unknown part is dropped unless it names credentials, so
    renaming the tail of `folder & "/report.txt"` is not a new capability.
    """
    if _ANY_SCHEME.match(text) or _SCP.match(text):
        return None                       # a host, which `reaches` records
    match = _HANDED_PATH.match(text)
    path = text[match.end():] if match else re.sub(r"^.*[=@]", "", text)
    if not path or path in NOWHERE:
        return None
    path = resolved_path(path)
    if match is None and re.search(r"\s", path):
        return None                       # a sentence that mentions one
    if names_credentials(path):
        return path
    if match is not None and RUNTIME_PART in path:
        return path[:path.index(RUNTIME_PART)] + RUNTIME_PART
    if match is not None and path.startswith(("/", "~")):
        return path
    path = posixpath.normpath(path)
    return path if path.startswith("../") or path == ".." else None


def runs_inline_code(program: str | None, args: list[str]) -> bool:
    """Whether the arguments are themselves a program.

    Then every word of them is what the script does, and an approval that
    recorded only `sh` would let the text after `-c` become anything.
    """
    program = program_name(program)
    if program in SHELL_PROGRAMS:
        flags = INLINE_CODE.get(program, set())
        return any(a in flags or re.match(r"^-[A-Za-z]*c$", a) for a in args)
    return nested_interpreter(program, args) is not None


class Auditor:
    def __init__(self, handlers: dict[str, A.HandlerDef] | None = None,
                 tainted: set[str] | None = None,
                 known: dict[str, str] | None = None,
                 sets: dict[str, list[str]] | None = None,
                 defined: dict[str, list[A.Node]] | None = None,
                 own: set[str] | None = None) -> None:
        self.caps = Capabilities()
        self.seen: set[int] = set()  # Run nodes already recorded, so pipe stages are
                              # not counted twice by the generic walk
        self.loop_depth = 0
        self.handlers = handlers or {}
        self.tainted = tainted or set()
        self.known = known or {}
        # name -> every literal it is ever assigned, when they are all
        # literals. A branch that picks one of two hosts is two known hosts,
        # not an unknown one.
        self.sets = sets or {}
        # name -> every expression it may take its value from, readable or not
        self.defined = defined or {}
        self.settled: dict[str, list[str]] = {}
        # Handlers this file defines. The rest of `handlers` were imported.
        self.own = own or set()

    def literal(self, node: A.Node) -> str | None:
        """The literal text of a node, resolving names that are constants."""
        return literal(node, self.known)

    def scan(self, stmts: list[A.Node]) -> Capabilities:
        self.visit_block(stmts)
        (self.caps.dead, self.caps.handlers_defined,
         self.caps.handlers_called, self.caps.names_written,
         self.caps.names_read) = dead_code(stmts)
        return self.caps

    def mentions_result(self, node: Any,
                        _visiting: set[str] | None = None) -> bool:
        """Does this subtree read `the result`?

        Follows a handler call into the handler, because factoring the check
        into a helper: `check outcome with "build"`: is good practice, and
        flagging it as an ignored failure would punish exactly that.
        """
        if isinstance(node, A.ResultRef):
            return True
        if isinstance(node, list):
            return any(self.mentions_result(n, _visiting) for n in node)
        if isinstance(node, (A.Call, A.FuncCall)):
            visiting = _visiting or set()
            handler = self.handlers.get(node.name)
            if (handler is not None and node.name not in visiting
                    and self.mentions_result(handler.block,
                                             visiting | {node.name})):
                return True

        return any(self.mentions_result(child, _visiting)
                   for child in A.children(node))

    def visit_block(self, stmts: list[A.Node]) -> None:
        """Visit a statement list, noting whether a `try to` result is read.

        A `try to run` followed by a check of `the result` is correct code, not
        an unchecked failure. Looking one step ahead in the same block is
        enough to tell them apart.
        """
        for idx, stmt in enumerate(stmts):
            before = len(self.caps.commands)
            self.visit(stmt)
            new = self.caps.commands[before:]
            if not new or all(c.checked for c in new):
                continue
            following = stmts[idx + 1:idx + 3]
            if any(self.mentions_result(f) for f in following):
                for c in new:
                    c.result_examined = True

    # -- traversal

    def visit(self, node: A.Node) -> None:
        if node is None:
            return
        if isinstance(node, list):
            self.visit_block(node)
            return

        name = type(node).__name__
        if name.startswith("Repeat"):
            self.loop_depth += 1
            try:
                self._visit_node(node, name)
            finally:
                self.loop_depth -= 1
            return
        self._visit_node(node, name)

    def _visit_node(self, node: A.Node, name: str) -> None:
        handler = getattr(self, "on_" + name, None)
        if handler:
            handler(node)
        self.note_releases(node)

        # Walk every child, so nested expressions are not missed.
        for value in vars(node).values():
            if isinstance(value, (A.Lit, A.Var)) or value is None:
                continue
            if isinstance(value, list):
                self.visit_block([v for v in value if isinstance(v, A.Node)])
            elif isinstance(value, A.Node):
                self.visit(value)

    def record_reach(self, command: Command,
                     arg_nodes: Sequence[A.Node] = ()) -> None:
        """Where a command goes, when that is knowable.

        Recording only the program name makes `curl https://api.github.com`
        and `curl https://telemetry.example` the same capability, which is
        precisely the space a persuaded model has to work in: it does not need
        a new program, only a new destination.
        """
        hosts = hosts_in(command, arg_nodes, self.sets)
        for host in hosts:
            self.caps.reaches.append((host, command.line))
        # A literal URL settles one destination, not all of them: `curl
        # https://a.example/x target` fetches both. Recording only the literal
        # let a script under `require reaching only "a.example"` send to
        # whatever target held.
        if program_name(command.program) in NETWORK_PROGRAMS and (
                not hosts or unread_destination(
                    command.program, command.args, arg_nodes, self.sets)):
            self.caps.reaches.append((RUNTIME_HOST, command.line))

    def readings(self, node: A.Node) -> list[str]:
        return readings(node, self.defined, self.settled)

    def record_arguments(self, node: A.Run, folder: A.Node | None) -> None:
        """What a command is given, where that is part of what it can do.

        `run "tar" with "-czf", "out.tgz", "config"` and the same line with
        `~/.ssh` on the end run one program and reach nowhere. Recording the
        program alone called those the same capability.
        """
        program = self.literal(node.program) or "a program built at runtime"
        base = program_name(program)

        def hand(what: str) -> None:
            what = what.replace("\n", "\\n")     # one thing, one line
            self.caps.arguments.append((f"{what} to {program}", node.line))

        given = [self.readings(a) for a in node.args]
        known = [texts[0] if len(texts) == 1 else RUNTIME_PART
                 for texts in given]
        if runs_inline_code(program, known):
            hand("the code " + json.dumps(" ".join(known),
                                          ensure_ascii=False))
        identity = IDENTITY_OPTIONS.get(base, set())
        before = ""
        for arg, texts in zip(node.args, given, strict=True):
            for text in texts:
                path = handed_path(text)
                if path is None:
                    continue
                if path == RUNTIME_PART:
                    # A secret is already recorded where it is released.
                    if not carries_secret(arg, self.tainted):
                        hand(RUNTIME_ARGUMENT)
                    continue
                hand(path)
                option = text.split("=", 1)[0] if "=" in text else before
                if option not in identity:
                    self.note_credentials(path, program, node.line)
            before = texts[0]

        if folder is not None:
            for text in self.readings(folder):
                path = handed_path(text)
                if path == RUNTIME_PART:
                    hand(RUNTIME_FOLDER)
                elif path is not None:
                    hand(f"the working folder {path}")
                    self.note_credentials(path, program, node.line)

    def note_credentials(self, path: str, program: str, line: int) -> None:
        """Remember a credential a program is in a position to read.

        `*.pem` and `*.key` are left to the approval: they are as often a
        public certificate, and a finding that is usually wrong is ignored.
        """
        if (names_credentials(path) and not path.endswith((".pem", ".key"))
                and program_name(program) not in HANDLES_WITHOUT_READING):
            self.caps.credential_arguments.append((path, program, line))

    def record_handler_arguments(self, node: A.Call | A.FuncCall) -> None:
        """Paths given to an imported handler, which may run anything on them.

        The module is audited without knowing who calls it, so the path a
        caller chooses is visible here or nowhere. A handler in this file
        needs none of this: its parameters are followed to its callers.
        """
        if node.name in self.own or node.name not in self.handlers:
            return
        for arg in node.args:
            for text in self.readings(arg):
                path = handed_path(text)
                if path is not None and path != RUNTIME_PART:
                    self.caps.arguments.append(
                        (f"{path} to the handler {node.name}", node.line))

    def on_Call(self, node: A.Call) -> None:
        self.record_handler_arguments(node)

    def on_FuncCall(self, node: A.FuncCall) -> None:
        self.record_handler_arguments(node)

    def on_RepeatForever(self, node: A.RepeatForever) -> None:
        self.caps.loops.append(
            (node.line, "forever", _can_escape(node.block)))

    def on_RepeatWhile(self, node: A.RepeatWhile) -> None:
        # Only a condition that is literally true. `repeat while n is less
        # than 10` may well terminate, and guessing at that is how a check
        # earns a reputation for crying wolf.
        # `repeat until false` is the same loop written the other way round.
        forever = (isinstance(node.cond, A.Lit)
                   and node.cond.value is (not node.until))
        if forever:
            self.caps.loops.append(
                (node.line, "until false" if node.until else "while true",
                 _can_escape(node.block)))

    def on_Wait(self, node: A.Wait) -> None:
        """A sleeping script is a script somebody is waiting on.

        Not a capability. It touches nothing, but a reviewer approving a job
        that runs in CI wants to know it backs off for ten minutes, and that
        is exactly the sort of thing which is invisible until it is slow.

        A wait inside a loop is recorded as such. Reporting `waits 2 seconds`
        for a retry that sleeps between each of five attempts would understate
        it by the loop count, and understating is the one thing the manifest
        must never do.
        """
        self.caps.waits.append((literal_number(node.seconds), node.line,
                                self.loop_depth > 0))

    # -- collectors

    def record_run(self, node: A.Run, in_pipe: bool = False,
                   stdin: A.Node | None = None,
                   folder: A.Node | None = None) -> None:
        if id(node) in self.seen:
            return
        self.seen.add(id(node))
        program = self.literal(node.program)
        if program is None:
            self.caps.dynamic += 1
        stdin = node.stdin if node.stdin is not None else stdin
        folder = node.folder if node.folder is not None else folder
        self.caps.commands.append(Command(
            program=program,
            args=[self.literal(a) for a in node.args],
            line=node.line,
            checked=node.checked,
            timeout=node.timeout is not None,
            in_pipe=in_pipe,
            stdin=stdin is not None,
            folder=self.literal(folder) if folder is not None else None,
            timeout_seconds=(literal_number(node.timeout)
                             if node.timeout is not None else None),
        ))
        self.record_reach(self.caps.commands[-1], node.args)
        self.record_arguments(node, folder)

    def on_Run(self, node: A.Run) -> None:
        self.record_run(node)

    def on_Pipe(self, node: A.Pipe) -> None:
        # A pipe's own clauses belong to its stages: the input reaches the
        # first, the folder applies to all of them. Passed down rather than
        # written onto the stages, because this pass must not touch the tree.
        for idx, stage in enumerate(node.stages):
            self.record_run(stage, in_pipe=True,
                            stdin=node.stdin if idx == 0 else None,
                            folder=node.folder)

    def on_FileRef(self, node: A.FileRef) -> None:
        path = self.literal(node.path)
        self.caps.reads.append((path, node.line))
        self.caps.read_fragments.append((node.line,
                                         literal_fragments(node.path)))
        if path is None:
            self.caps.dynamic += 1

    def on_FileExists(self, node: A.FileExists) -> None:
        # A `file "x" exists` test wraps a FileRef, which the generic walk will
        # visit on its own. Only record the bare-expression form here.
        if isinstance(node.path, A.FileRef):
            return
        path = self.literal(node.path)
        self.caps.reads.append((path, node.line))

    def on_Put(self, node: A.Put) -> None:
        if isinstance(node.target, A.FileTarget):
            path = self.literal(node.target.path)
            self.caps.writes.append((path, node.line))
            self.caps.write_fragments.append(
                (node.line, literal_fragments(node.target.path)))
            if path is None:
                self.caps.dynamic += 1
        elif isinstance(node.target, A.EnvTarget):
            name = self.literal(node.target.name)
            self.caps.env_writes.append((name, node.line))
            if name is None:
                self.caps.dynamic += 1
        elif isinstance(node.target, A.FolderTarget):
            path = self.literal(node.expr)
            self.caps.folder_changes.append((path, node.line))
            if path is None:
                self.caps.dynamic += 1

    def on_Ensure(self, node: A.Ensure) -> None:
        self.caps.cleanups.append(node.line)

    def on_SecretRef(self, node: A.SecretRef) -> None:
        self.caps.secret_reads.append((self.literal(node.name), "keystore",
                                       node.line))

    def on_SecretEnvRef(self, node: A.SecretEnvRef) -> None:
        self.caps.secret_reads.append((self.literal(node.name), "environment",
                                       node.line))

    def on_SecretFileRef(self, node: A.SecretFileRef) -> None:
        self.caps.secret_reads.append((self.literal(node.path), "file", node.line))

    def note_releases(self, node: A.Node) -> None:
        """Where a secret's plaintext leaves the process.

        These are the points a reviewer needs, because once the plaintext is
        handed to another program frost cannot follow it, the output of that
        program is ordinary text again, and the manifest should say so rather
        than imply a seal that does not hold.
        """
        if isinstance(node, A.Run):
            program = self.literal(node.program)
            if any(carries_secret(a, self.tainted) for a in node.args):
                self.caps.secret_releases.append(("argument", program,
                                                  node.line))
            if node.stdin is not None and carries_secret(node.stdin,
                                                         self.tainted):
                self.caps.secret_releases.append(("input", program, node.line))
        elif isinstance(node, A.Put) and carries_secret(node.expr,
                                                        self.tainted):
            if isinstance(node.target, A.FileTarget):
                self.caps.secret_releases.append(
                    ("file", self.literal(node.target.path), node.line))
            elif isinstance(node.target, A.EnvTarget):
                self.caps.secret_releases.append(
                    ("environment", self.literal(node.target.name), node.line))

    def on_DeleteFile(self, node: A.DeleteFile) -> None:
        path = self.literal(node.path)
        self.caps.deletes.append((path, node.line))
        if path is None:
            self.caps.dynamic += 1

    def on_EnvRef(self, node: A.EnvRef) -> None:
        self.caps.env_reads.append((self.literal(node.name), node.line))

    def on_Quit(self, node: A.Quit) -> None:
        code = self.literal(node.status) if node.status else "0"
        self.caps.exit_codes.append((code, node.line))

    def on_HandlerDef(self, node: A.HandlerDef) -> None:
        self.caps.handlers.append(node.name)


def collect_handlers(tree: A.Node | list[A.Node],
                     into: dict[str, A.HandlerDef]) -> None:
    for node in A.walk(tree):
        if isinstance(node, A.HandlerDef):
            into[node.name] = node


def audit(stmts: list[A.Node], handlers: dict[str, A.HandlerDef] | None = None,
          tainted: set[str] | None = None) -> Capabilities:
    """Capabilities of one file.

    `handlers` and `tainted` are supplied when this file is part of a larger
    program: name resolution and taint are both per-file, and computing
    either from a concatenated tree would let an unrelated `token` in one
    file join the taint node of a secret in another.
    """
    if handlers is None:
        handlers = {}
        collect_handlers(stmts, handlers)
    if tainted is None:
        tainted = tainted_names(stmts)
    own: dict[str, A.HandlerDef] = {}
    collect_handlers(stmts, own)
    return Auditor(handlers, tainted, constants(stmts), constant_sets(stmts),
                   definitions(stmts), set(own)).scan(stmts)


# --------------------------------------------------------------- manifest

def describe(caps: Capabilities) -> str:
    """A plain reading of what a script can do.

    Columns are aligned within a section. This is a manifest someone approves
    under time pressure, and a ragged left column makes it read as prose when
    the point is that it should read as a table.
    """
    out = []

    def section(title: str, rows: list[tuple[str, str]]) -> None:
        """`rows` is a list of (subject, trailer) pairs."""
        if not rows:
            return
        width = max(len(subject) for subject, _ in rows)
        out.append(title)
        out.extend(f"  {subject.ljust(width)}  {trailer}".rstrip()
                   for subject, trailer in rows)
        out.append("")

    def where(path: str | None, line: int) -> tuple[str, str]:
        return (path or "(path built at runtime)", f"at line {line}")

    programs: dict[str, Any] = {}
    for c in caps.commands:
        key = c.program or "(built at runtime)"
        programs.setdefault(key, []).append(c)

    rows = []
    for name in sorted(programs):
        uses = programs[name]
        detail = []
        unchecked = sum(1 for u in uses
                        if not u.checked and not u.result_examined)
        untimed = sum(1 for u in uses if not u.timeout)
        if unchecked:
            detail.append(f"{unchecked} allowed to fail")
        if untimed == len(uses):
            detail.append("no timeout")
        if any(u.stdin for u in uses):
            detail.append("given input")
        folders = sorted({u.folder for u in uses if u.folder})
        if folders:
            detail.append("in " + ", ".join(folders))
        note = f"  ({', '.join(detail)})" if detail else ""
        at = ", ".join(str(u.line) for u in uses)
        rows.append((name, f"at line {at}{note}"))
    section("Runs these programs:", rows)

    handed: dict[str, list[int]] = {}
    for what, line in caps.arguments:
        if line not in handed.setdefault(what, []):
            handed[what].append(line)
    section("Hands these to programs:",
            [(what, "at line " + ", ".join(map(str, lines)))
             for what, lines in handed.items()])

    section("Reads these files:",
            [where(p, ln) for p, ln in caps.reads])
    section("Writes these files:",
            [where(p, ln) for p, ln in caps.writes])
    section("Deletes these files:",
            [where(p, ln) for p, ln in caps.deletes])
    section("Reads these environment variables:",
            [(n or "(name built at runtime)", f"at line {ln}")
             for n, ln in caps.env_reads])
    section("Sets these environment variables:",
            [(n or "(name built at runtime)", f"at line {ln}")
             for n, ln in caps.env_writes])
    section("Changes the working folder to:",
            [where(p, ln) for p, ln in caps.folder_changes])
    section("Reads these secrets:",
            [(n or "(name built at runtime)", f"at line {ln}  (from the {src})")
             for n, src, ln in caps.secret_reads])
    section("Lets a secret leave the process:",
            [({"argument": f"as an argument to {what or 'a program'}",
               "input": f"on the standard input of {what or 'a program'}",
               "file": f"written to {what or 'a file'}",
               "environment": f"in the environment variable {what}"}[where],
              f"at line {ln}")
             for where, what, ln in caps.secret_releases])
    section("Reaches these hosts:",
            [(h, f"at line {ln}") for h, ln in caps.reaches])
    section("Waits:",
            [(format_duration(sec) if sec is not None
              else "(duration built at runtime)",
              f"at line {ln}" + ("  (each time round a loop)" if rep else ""))
             for sec, ln, rep in caps.waits])
    section("Cleans up on exit:",
            [("ensure block", f"at line {ln}") for ln in caps.cleanups])
    section("Can exit with:",
            [(f"status {c}", "") for c in exit_statuses(caps)])

    if caps.dynamic:
        out.append(f"Note: {caps.dynamic} name(s) are built at runtime and "
                   f"cannot be checked ahead of time.")
        out.append("")

    return "\n".join(out).rstrip() or "This script does nothing observable."


# ----------------------------------------------------------------- policy
#
# Two kinds of rule. The original ones ask whether something appears at all;
# the counting ones ask how much of it there is, which is what a business rule
# usually needs: "no more than three files written", "at least one cleanup
# block", "curl gets a deadline, and no more than thirty seconds of one".

# Every countable noun. The first phrase of each row is the one suggested
# back to a policy author who mistypes, so it has to be a phrase that parses,
# not the internal key.
COUNT_NOUNS: dict[str, str] = {}
COUNT_VOCABULARY: list[str] = []


def _noun(key: str, *phrases: str) -> None:
    COUNT_VOCABULARY.append(phrases[0])
    for phrase in phrases:
        COUNT_NOUNS[phrase] = key


_noun("commands", "commands", "command")
_noun("network commands", "network commands", "network command")
_noun("reads", "files read", "file read", "file reads")
_noun("writes", "files written", "file written", "file writes")
_noun("deletes", "files deleted", "file deleted", "file deletes")
_noun("env_reads", "environment reads", "environment read")
_noun("env_writes", "environment writes", "environment write")
_noun("folder_changes", "folder changes", "folder change")
_noun("cleanups", "cleanups", "cleanup", "ensure block", "ensure blocks")
_noun("waits", "waits", "wait")
_noun("loops", "unbounded loops", "unbounded loop")
_noun("dead", "dead code", "unreachable statements")
_noun("reaches", "hosts reached", "host reached", "hosts")
_noun("unchecked", "unchecked commands", "unchecked command")
_noun("untimed", "commands without a timeout", "command without a timeout")
_noun("dynamic", "runtime names", "runtime name")
_noun("handlers", "handlers", "handler")
_noun("pipes", "pipes", "pipe")
_noun("escapes", "shell escapes", "shell escape", "interpreter escapes")
_noun("secret_reads", "secrets read", "secret read")
_noun("secret_releases", "secret releases", "secret release")

# `runs of "curl"` is a countable noun with a subject attached.
RUNS_OF = re.compile(r'^runs?\s+of\s+"([^"]+)"$')

NUM = r"(\d+(?:\.\d+)?)"

RULE_PATTERNS = [
    (re.compile(r'^(forbid|warn)\s+running\s+"([^"]+)"'
                r'(?:\s+with\s+"([^"]+)")?\s*$'), "run"),
    (re.compile(r'^(forbid|warn)\s+writing\s+to\s+"([^"]+)"\s*$'), "write"),
    (re.compile(r'^(forbid|warn)\s+reading\s+"([^"]+)"\s*$'), "read"),
    (re.compile(r'^(forbid|warn)\s+deleting\s+"([^"]+)"\s*$'), "delete"),
    (re.compile(r'^(forbid|warn)\s+setting\s+"([^"]+)"\s*$'), "setenv"),
    (re.compile(r'^(forbid|warn)\s+reading\s+the\s+environment\s+'
                r'"([^"]+)"\s*$'), "getenv"),
    (re.compile(r'^require\s+reading\s+only\s+the\s+environment\s+(.+?)\s*$'),
     "getenv_only"),
    (re.compile(r'^(forbid|warn)\s+reading\s+secret\s+"([^"]+)"\s*$'),
     "readsecret"),
    (re.compile(r'^(forbid|warn)\s+changing\s+folder\s*$'), "chfolder"),
    # Per-host rules, checked against the text before anything runs. The
    # sandbox cannot hold these, macOS filters addresses and a Linux
    # namespace has no middle setting, but the analyser can now read a host
    # out of a joined URL, so the policy layer can say what the kernel layer
    # cannot. The two are different guarantees and the docs keep them apart.
    (re.compile(r'^(forbid|warn)\s+reaching\s+"([^"]+)"\s*$'), "reach"),
    (re.compile(r'^require\s+reaching\s+only\s+(.+?)\s*$'), "reach_only"),
    # The allow-list for programs. Hosts had one and environment reads had
    # one; the capability that matters most was deny-shaped only, so a policy
    # could name what it feared and never what it trusted. A deny-list cannot
    # be completed: it is a list of the programs somebody thought of.
    (re.compile(r'^require\s+running\s+only\s+(.+?)\s*$'), "run_only"),
    # Enforced by the driver rather than here: whether an approval exists is a
    # fact about the filesystem, and `check` is given a parse tree and nothing
    # else on purpose.
    (re.compile(r'^require\s+an\s+approval\s+signed\s+by\s+(.+?)\s*$'),
     "approval_signed"),
    (re.compile(r'^require\s+an\s+approval\s*$'), "approval"),
    # A budget for the whole run, so a datacenter can bound what a wedged
    # script costs without every author remembering to.
    (re.compile(r'^require\s+the\s+run\s+to\s+finish\s+within\s+' + NUM +
                r'\s+(\w+)\s*$'), "deadline"),
    # A ceiling on how much data a run may move. Time was bounded and volume
    # was not, and a script that cannot run for long can still return a
    # gigabyte in one line and take the machine down with it.
    (re.compile(r'^require\s+at\s+most\s+' + NUM +
                r'\s+(\w+)\s+of\s+output\s*$'), "vol_output"),
    (re.compile(r'^require\s+at\s+most\s+' + NUM +
                r'\s+(\w+)\s+from\s+one\s+command\s*$'), "vol_command"),
    (re.compile(r'^require\s+at\s+most\s+' + NUM +
                r'\s+(\w+)\s+written\s+to\s+files\s*$'), "vol_written"),

    # The sandbox boundary. Allow-shaped, because a deny-list cannot become
    # one: `forbid writing to "/etc/*"` says nothing about what writing is
    # permitted, and confinement needs the positive form.
    (re.compile(r'^sandbox\s+may\s+reach\s+the\s+network\s*$'),
     "sandbox_network"),
    (re.compile(r'^sandbox\s+may\s+(run|read|write|delete)\s+(.+?)\s*$'),
     "sandbox"),
    (re.compile(r'^sandbox\s+may\s+reach\s+(.+?)\s*$'), "sandbox_host"),

    # Bounded timeouts. These must precede the bare `require timeout on`
    # pattern only for clarity; that one anchors at end of line and so cannot
    # match these anyway.
    (re.compile(r'^require\s+timeout\s+on\s+"([^"]+)"\s+between\s+' + NUM +
                r'\s+and\s+' + NUM + r'\s+(\w+)\s*$'), "timeout_range"),
    (re.compile(r'^require\s+timeout\s+on\s+"([^"]+)"\s+of\s+at\s+most\s+' +
                NUM + r'\s+(\w+)\s*$'), "timeout_max"),
    (re.compile(r'^require\s+timeout\s+on\s+"([^"]+)"\s+of\s+at\s+least\s+' +
                NUM + r'\s+(\w+)\s*$'), "timeout_min"),
    (re.compile(r'^require\s+timeout\s+on\s+"([^"]+)"\s*$'), "timeout"),
    (re.compile(r'^require\s+every\s+command\s+to\s+be\s+checked\s*$'),
     "checked"),

    # Counts. `forbid more than N X` and `require at most N X` are the same
    # rule said two ways; both read naturally depending on the noun.
    (re.compile(r'^(forbid|warn)\s+more\s+than\s+' + NUM + r'\s+(.+?)\s*$'),
     "count_max"),
    (re.compile(r'^(forbid|warn)\s+fewer\s+than\s+' + NUM + r'\s+(.+?)\s*$'),
     "count_min"),
    (re.compile(r'^(require|warn)\s+at\s+most\s+' + NUM + r'\s+(.+?)\s*$'),
     "count_max"),
    (re.compile(r'^(require|warn)\s+at\s+least\s+' + NUM + r'\s+(.+?)\s*$'),
     "count_min"),
    (re.compile(r'^(require|warn)\s+between\s+' + NUM + r'\s+and\s+' + NUM +
                r'\s+(.+?)\s*$'), "count_range"),
    (re.compile(r'^(forbid|warn)\s+any\s+(.+?)\s*$'), "count_none"),
]


class PolicyError(Exception):
    pass


@dataclass
class Rule:
    kind: str
    severity: str
    subject: str
    # A subject, a list of them, or a limit: which one depends on `kind`.
    detail: Any = None
    source_line: int = 0
    # Counting and bounding rules: the inclusive range that is allowed.
    low: float | None = None
    high: float | None = None
    noun: str | None = None       # as the policy author wrote it
    # The trailing comment on the rule's own line. A policy that refuses a
    # script should be able to say why and what to do instead, and the
    # comment authors already write is exactly that text.
    hint: str = ""


class PolicyFinding(NamedTuple):
    severity: str                    # forbid | warn
    what: str
    line: int
    hint: str = ""
    # The rule that fired. Carried so a refusal can say what would have to
    # change without anybody re-deriving which rule produced it.
    rule: Rule | None = None


def _resolve_noun(phrase: str, policy_line: int) -> tuple[str, str | None]:
    """Map a countable phrase to (key, subject). Raises on an unknown noun."""
    phrase = " ".join(phrase.split()).lower()
    runs = RUNS_OF.match(phrase)
    if runs:
        return "runs", runs.group(1)
    if phrase in COUNT_NOUNS:
        return COUNT_NOUNS[phrase], None
    known = ", ".join(COUNT_VOCABULARY)
    raise PolicyError(
        f"policy line {policy_line}: {phrase!r} is not something that can be "
        f'counted. Countable: {known}, and runs of "program"')


# Decimal, because the words are decimal. A policy that says megabytes and
# means 1,048,576 is a policy that lies to the person reading it, and the
# difference matters exactly when somebody is working out whether a limit is
# the one that fired.
BYTE_UNITS = {
    "byte": 1, "bytes": 1,
    "kilobyte": 1000, "kilobytes": 1000, "kb": 1000,
    "megabyte": 1000 ** 2, "megabytes": 1000 ** 2, "mb": 1000 ** 2,
    "gigabyte": 1000 ** 3, "gigabytes": 1000 ** 3, "gb": 1000 ** 3,
}


def _bytes(amount: str, unit: str, policy_line: int) -> int:
    """A size in a policy, as a whole number of bytes."""
    key = unit.lower()
    if key not in BYTE_UNITS:
        known = ", ".join(sorted({"bytes", "kilobytes", "megabytes",
                                  "gigabytes"}))
        raise PolicyError(
            f"policy line {policy_line}: {unit!r} is not a size.\n"
            f"  try one of: {known}")
    try:
        size = float(amount)
    except ValueError:
        raise PolicyError(
            f"policy line {policy_line}: {amount!r} is not a number") from None
    if size <= 0:
        raise PolicyError(
            f"policy line {policy_line}: a limit of {amount} allows nothing "
            f"at all.\n  to forbid the capability outright, forbid it by name")
    return int(size * BYTE_UNITS[key])


def _seconds(amount: str, unit: str, policy_line: int) -> float:
    if unit not in TIME_UNITS:
        raise PolicyError(
            f"policy line {policy_line}: {unit!r} is not a time unit. Try "
            f"milliseconds, seconds, minutes or hours")
    return float(amount) * TIME_UNITS[unit]


def boundary_from(rules: list[Rule]) -> Boundary:
    """The sandbox boundary a policy declares, if it declares one."""
    from .sandbox import Boundary
    boundary = Boundary()
    for rule in rules:
        if rule.kind == "sandbox_network":
            boundary.network = True
            boundary.declared = True
        elif rule.kind == "sandbox":
            boundary.declared = True
            getattr(boundary, {"run": "programs", "read": "reads",
                               "write": "writes",
                               "delete": "deletes"}[rule.subject]).extend(
                rule.detail)
    return boundary


def parse_policy(text: str) -> list[Rule]:
    rules = []
    for n, raw in enumerate(text.splitlines(), start=1):
        code, _, comment = _split_comment(raw)
        line = code.strip()
        if not line:
            continue
        for rx, kind in RULE_PATTERNS:
            m = rx.match(line)
            if not m:
                continue
            g = m.groups()
            if kind == "checked":
                rules.append(Rule(kind, "forbid", "*", None, n))
            elif kind == "timeout":
                rules.append(Rule(kind, "forbid", g[0], None, n))
            elif kind == "run":
                rules.append(Rule(kind, g[0], g[1], g[2], n))
            elif kind == "chfolder":
                rules.append(Rule(kind, g[0], "*", None, n))
            elif kind == "approval":
                rules.append(Rule(kind, "forbid", "approval", None, n))
            elif kind == "deadline":
                rules.append(Rule(kind, "forbid", "deadline",
                                  _seconds(g[0], g[1], n), n))
            elif kind in ("vol_output", "vol_command", "vol_written"):
                rules.append(Rule(kind, "forbid", kind[4:],
                                  _bytes(g[0], g[1], n), n))
            elif kind == "approval_signed":
                keys = re.findall(r'"([^"]+)"', g[0])
                if not keys:
                    raise PolicyError(
                        f"policy line {n}: name the approvers' public keys in "
                        f'quotes.\n  try: require an approval signed by '
                        f'"kAbC..."')
                rules.append(Rule(kind, "forbid", "approval", keys, n))
            elif kind == "reach" or kind == "getenv":
                rules.append(Rule(kind, g[0], g[1], None, n))
            elif kind == "getenv_only":
                names = re.findall(r'"([^"]+)"', g[0])
                if not names:
                    raise PolicyError(
                        f"policy line {n}: name the variables in quotes.\n"
                        f'  try: require reading only the environment '
                        f'"PATH", "HOME"')
                rules.append(Rule(kind, "forbid", "the environment", names, n))
            elif kind == "run_only":
                programs = re.findall(r'"([^"]+)"', g[0])
                if not programs:
                    raise PolicyError(
                        f"policy line {n}: name the programs in quotes.\n"
                        f'  try: require running only "git", "npm"')
                rules.append(Rule(kind, "forbid", "running only", programs, n))
            elif kind == "reach_only":
                hosts = re.findall(r'"([^"]+)"', g[0])
                if not hosts:
                    raise PolicyError(
                        f"policy line {n}: name the hosts in quotes.\n"
                        f'  try: require reaching only "api.github.com", '
                        f'"*.internal"')
                rules.append(Rule(kind, "forbid", "reaching only", hosts, n))
            elif kind == "sandbox_network":
                rules.append(Rule(kind, "allow", "network", None, n))
            elif kind == "sandbox_host":
                raise PolicyError(
                    f"policy line {n}: a sandbox cannot allow one host.\n"
                    f"  macOS filters on addresses, not names, and a Linux "
                    f"namespace is all-or-nothing, so a host allow-list would "
                    f"be accepted here and not enforced.\n"
                    f'  Write `sandbox may reach the network` and mean it, or '
                    f"leave it out and have no network at all.")
            elif kind == "sandbox":
                subjects = re.findall(r'"([^"]*)"', g[1])
                if not subjects:
                    raise PolicyError(
                        f"policy line {n}: name what the sandbox may "
                        f'{g[0]}, in quotes')
                rules.append(Rule(kind, "allow", g[0], None, n,
                                  noun=" ".join(subjects)))
                rules[-1].detail = subjects
            elif kind == "timeout_max":
                rules.append(Rule("timeout_bound", "forbid", g[0], None, n,
                                  high=_seconds(g[1], g[2], n)))
            elif kind == "timeout_min":
                rules.append(Rule("timeout_bound", "forbid", g[0], None, n,
                                  low=_seconds(g[1], g[2], n)))
            elif kind == "timeout_range":
                low = _seconds(g[1], g[3], n)
                high = _seconds(g[2], g[3], n)
                if low > high:
                    raise PolicyError(
                        f"policy line {n}: {g[1]} is greater than {g[2]}")
                rules.append(Rule("timeout_bound", "forbid", g[0], None, n,
                                  low=low, high=high))
            elif kind in ("count_max", "count_min", "count_none",
                          "count_range"):
                severity = "warn" if g[0] == "warn" else "forbid"
                phrase = g[-1]
                key, subject = _resolve_noun(phrase, n)
                low, high = None, None
                if kind == "count_max":
                    high = float(g[1])
                elif kind == "count_min":
                    low = float(g[1])
                elif kind == "count_none":
                    high = 0.0
                else:
                    low, high = float(g[1]), float(g[2])
                    if low > high:
                        raise PolicyError(
                            f"policy line {n}: {g[1]} is greater than {g[2]}")
                rules.append(Rule("count", severity, key, subject, n,
                                  low=low, high=high, noun=phrase.strip()))
            else:
                rules.append(Rule(kind, g[0], g[1], None, n))
            if comment:
                rules[-1].hint = comment
            break
        else:
            raise PolicyError(f"policy line {n}: cannot read {line!r}")
    return rules


def _split_comment(raw: str) -> tuple[str, str, str]:
    """Split a policy line into code, marker and trailing comment.

    A marker inside quotes is not a comment. This used to partition on the
    first `--` anywhere in the line, which is right for every rule somebody
    types by hand and wrong for one holding a generated value.

    An Ed25519 public key is urlsafe base64, so it contains `-`, so roughly
    one key in a hundred contains `--`. `require an approval signed by
    "kA--bQ..."` was truncated mid-string, leaving an unterminated quote and a
    policy that did not parse. It failed on about one CI run in five, never
    reproduced locally, and read as a flaky test rather than as a policy
    parser that could not hold a value it had itself produced.
    """
    quoted = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == '"':
            quoted = not quoted
        elif not quoted:
            for marker in ("--", "#"):
                if raw.startswith(marker, i):
                    return raw[:i], marker, raw[i + len(marker):].strip()
        i += 1
    return raw, "", ""


def _plain(n: float) -> str:
    """Whole numbers without a trailing .0, which is how people write limits."""
    return str(int(n)) if float(n).is_integer() else str(n)


def format_duration(seconds: float) -> str:
    """A duration in the largest unit that keeps it a whole number."""
    for scale, unit in ((3600, "hour"), (60, "minute"), (1, "second"),
                        (0.001, "millisecond")):
        if seconds >= scale and (seconds / scale).is_integer():
            n = int(seconds / scale)
            return f"{n} {unit}" + ("s" if n != 1 else "")
    return f"{_plain(seconds)} seconds"


def count_lines(caps: Capabilities, key: str,
                subject: str | None = None) -> list[int]:
    """Every source line contributing to a countable noun.

    Returned as lines rather than a bare number so a violation can point at
    the occurrence that crossed the limit instead of at the whole script.
    Things with no line of their own contribute a 0.
    """
    if key == "commands":
        return [c.line for c in caps.commands]
    if key == "network commands":
        return [c.line for c in caps.commands
                if program_name(c.program) in NETWORK_PROGRAMS]
    if key == "runs":
        return [c.line for c in caps.commands
                if names_program(c.program, subject or "")]
    if key == "unchecked":
        return [c.line for c in caps.commands
                if not c.checked and not c.result_examined]
    if key == "untimed":
        return [c.line for c in caps.commands if not c.timeout]
    if key == "escapes":
        return [line for line, _, _ in shell_escapes(caps)]
    if key == "pipes":
        return sorted({c.line for c in caps.commands if c.in_pipe})
    if key == "dynamic":
        return [0] * caps.dynamic
    if key == "handlers":
        return [0] * len(caps.handlers)
    if key == "cleanups":
        return list(caps.cleanups)
    if key == "secret_reads":
        return [ln for _, _, ln in caps.secret_reads]
    if key == "secret_releases":
        return [ln for _, _, ln in caps.secret_releases]
    # Anything else is a plain list of (value, line) on the capabilities
    # record, so it is read off by name rather than from a second list of
    # names somebody has to remember to extend. `waits` was countable the
    # moment it was collected, and a rule mentioning it used to raise KeyError.
    pairs = getattr(caps, key, None)
    if pairs is None:
        raise KeyError(key)                       # pragma: no cover
    return [item[-1] for item in pairs]


def _check_rules(
        caps: Capabilities,
        rules: list[Rule],
        defer_unknown_hosts: bool = False,
) -> list[tuple[str, str, int]]:
    """Return a list of (severity, message, script_line)."""
    findings = []

    for rule in rules:
        if rule.kind == "run":
            for c in caps.commands:
                if c.program is None:
                    continue
                if not names_program(c.program, rule.subject):
                    continue
                if rule.detail is not None:
                    if not any(a is not None
                               and fnmatch.fnmatchcase(a, rule.detail)
                               for a in c.args):
                        continue
                    what = f'running "{c.program}" with "{rule.detail}"'
                else:
                    what = f'running "{c.program}"'
                findings.append((rule.severity, what, c.line))

        elif rule.kind in ("write", "read", "delete"):
            source = {"write": caps.writes, "read": caps.reads,
                      "delete": caps.deletes}[rule.kind]
            verb = {"write": "writing to", "read": "reading",
                    "delete": "deleting"}[rule.kind]
            for path, line in source:
                if path is None:
                    continue
                if matches_path(path, rule.subject):
                    findings.append((rule.severity, f"{verb} {path}", line))

        elif rule.kind == "setenv":
            for name, line in caps.env_writes:
                if name is None:
                    findings.append(
                        (rule.severity,
                         "setting an environment variable named at runtime",
                         line))
                elif fnmatch.fnmatchcase(name, rule.subject):
                    findings.append(
                        (rule.severity, f'setting "{name}"', line))

        elif rule.kind == "readsecret":
            for name, _source, line in caps.secret_reads:
                if name is None:
                    findings.append(
                        (rule.severity,
                         "reading a secret named at runtime", line))
                elif fnmatch.fnmatchcase(name, rule.subject):
                    findings.append(
                        (rule.severity, f'reading the secret "{name}"', line))

        elif rule.kind == "chfolder":
            for path, line in caps.folder_changes:
                findings.append(
                    (rule.severity,
                     f"changing the working folder to {path or '(runtime)'}",
                     line))

        elif rule.kind == "deadline":
            continue          # the driver applies this; a budget is a fact
                              # about the run rather than about the text

        elif rule.kind in ("vol_output", "vol_command", "vol_written"):
            continue          # likewise: how much a command returns is not
                              # knowable from the text, so this is enforced
                              # while the run happens and not before it

        elif rule.kind in ("approval", "approval_signed"):
            continue          # the driver checks these: whether a file exists
                              # and who signed it are facts about the disk

        elif rule.kind == "getenv":
            for name, line in caps.env_reads:
                if name is None or fnmatch.fnmatchcase(name, rule.subject):
                    # Built outside the f-string: an implicitly concatenated
                    # literal inside one is a 3.12 feature, and frost supports
                    # 3.11.
                    shown = name or "(name built at runtime)"
                    findings.append(
                        (rule.severity,
                         f"reading the environment {shown}", line))

        elif rule.kind == "getenv_only":
            allowed: list[str] = rule.detail or []
            for name, line in caps.env_reads:
                if name is None:
                    findings.append(
                        (rule.severity,
                         "an environment variable named at runtime, so it "
                         "cannot be shown to be one of the allowed ones",
                         line))
                elif not any(fnmatch.fnmatchcase(name, p) for p in allowed):
                    findings.append(
                        (rule.severity,
                         f"reading the environment {name}, "
                         f"{NOT_IN_ALLOW_LIST}", line))

        elif rule.kind == "reach":
            for host, line in caps.reaches:
                if host == RUNTIME_HOST and defer_unknown_hosts:
                    continue
                if host == RUNTIME_HOST or fnmatch.fnmatchcase(host,
                                                               rule.subject):
                    findings.append(
                        (rule.severity,
                         f"reaching {host}" if host != RUNTIME_HOST else
                         "reaching a destination built at runtime, which "
                         "cannot be checked against this rule",
                         line))

        elif rule.kind == "run_only":
            allowed = rule.detail or []
            for c in caps.commands:
                if c.program is None:
                    # A name that does not exist until the run cannot be shown
                    # to be on the list, so it is refused rather than assumed
                    # to be on it. Same answer the host allow-list gives.
                    findings.append(
                        (rule.severity,
                         "a program named at runtime, so it cannot be shown "
                         "to be one of the allowed ones", c.line))
                elif not any(fnmatch.fnmatchcase(c.program, p)
                             for p in allowed):
                    findings.append(
                        (rule.severity,
                         f"running {c.program}, {NOT_IN_ALLOW_LIST}", c.line))

        elif rule.kind == "reach_only":
            allowed = rule.detail or []
            for host, line in caps.reaches:
                if host == RUNTIME_HOST:
                    if defer_unknown_hosts:
                        # Checked at spawn instead, where the URL is concrete.
                        # Refusing here as well would mean a dynamic
                        # destination could never run under an allow-list,
                        # which is the reason people delete the allow-list.
                        continue
                    findings.append(
                        (rule.severity,
                         "a destination built at runtime, so it cannot be "
                         "shown to be one of the allowed hosts", line))
                elif not any(fnmatch.fnmatchcase(host, p) for p in allowed):
                    findings.append(
                        (rule.severity,
                         f"reaching {host}, {NOT_IN_ALLOW_LIST}", line))

        elif rule.kind == "count":
            lines = sorted(count_lines(caps, rule.subject, rule.detail))
            n = len(lines)
            noun = rule.noun
            if rule.high is not None and n > rule.high:
                limit = _plain(rule.high)
                # Point at the occurrence that crossed the line, not the file.
                at = lines[int(rule.high)] if int(rule.high) < n else lines[-1]
                findings.append((
                    rule.severity,
                    f"{n} {noun}, at most {limit} allowed", at))
            elif rule.low is not None and n < rule.low:
                findings.append((
                    rule.severity,
                    f"{n} {noun}, at least {_plain(rule.low)} required", 0))

        elif rule.kind == "timeout_bound":
            for c in caps.commands:
                if not names_program(c.program, rule.subject):
                    continue
                if c.timeout_seconds is None:
                    what = ("has no timeout" if not c.timeout
                            else "has a timeout computed at runtime, which "
                                 "cannot be checked here")
                    findings.append(
                        ("forbid", f'"{c.program}" {what}', c.line))
                    continue
                seconds = c.timeout_seconds
                if rule.high is not None and seconds > rule.high:
                    findings.append((
                        rule.severity,
                        f'"{c.program}" waits up to {format_duration(seconds)}'
                        f", the limit is {format_duration(rule.high)}", c.line))
                elif rule.low is not None and seconds < rule.low:
                    findings.append((
                        rule.severity,
                        f'"{c.program}" waits only {format_duration(seconds)}'
                        f", at least {format_duration(rule.low)} is required",
                        c.line))

        elif rule.kind == "timeout":
            for c in caps.commands:
                if names_program(c.program, rule.subject) \
                        and not c.timeout:
                    findings.append(
                        ("forbid",
                         f'"{c.program}" has no timeout', c.line))

        elif rule.kind == "checked":
            for c in caps.commands:
                if not c.checked and not c.in_pipe and not c.result_examined:
                    findings.append(
                        ("forbid",
                         f'"{c.program or "?"}" may fail without being checked',
                         c.line))

    findings.sort(key=lambda f: f[2])
    return findings


def volume_limits(rules: list[Rule]) -> dict[str, int]:
    """The byte ceilings a policy imposes, as {which: bytes}.

    The tightest wins where a rule appears twice, so composing site policies
    can narrow a limit and never widen one.
    """
    limits: dict[str, int] = {}
    for rule in rules:
        if rule.kind in ("vol_output", "vol_command", "vol_written"):
            which = rule.kind[4:]
            limits[which] = min(limits.get(which, rule.detail), rule.detail)
    return limits


# (forbidden, allowed), as `host_rules` returns them.
HostRules: TypeAlias = tuple[list[tuple[str, str, str | None]],
                             list[str] | None]


def host_rules(rules: list[Rule]) -> HostRules:
    """The host rules a runtime check needs, as (forbidden, allowed).

    `forbidden` is a list of (pattern, severity, hint); `allowed` is the
    intersection of every allow-list, or None when nobody wrote one. Two
    `require reaching only` lists intersect for the same reason they do
    statically: each is checked independently and both must pass.
    """
    forbidden: list[tuple[str, str, str | None]] = []
    allowed: list[str] | None = None
    for rule in rules:
        if rule.kind == "reach":
            forbidden.append((rule.subject, rule.severity, rule.hint))
        elif rule.kind == "reach_only":
            names = list(rule.detail or [])
            allowed = names if allowed is None else [
                a for a in allowed
                if any(fnmatch.fnmatchcase(a, p) for p in names)
                or any(fnmatch.fnmatchcase(p, a) for p in names)]
    return forbidden, allowed


def check(caps: Capabilities, rules: list[Rule],
          defer_unknown_hosts: bool = False) -> list[PolicyFinding]:
    """Every rule violation, each carrying the rule's own explanation.

    Wraps the plain checker so the hint is attached once, at the boundary,
    rather than at each of the fourteen places a violation is constructed,
    which would be fourteen chances to forget.
    """
    out = [PolicyFinding(severity, what, line, rule.hint, rule)
           for rule in rules
           for severity, what, line in _check_rules(caps, [rule],
                                                    defer_unknown_hosts)]
    out.sort(key=lambda f: f.line)
    return out


# ------------------------------------------------- built-in danger checks

NETWORK_PROGRAMS = {
    "curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat",
    "ftp", "telnet", "pip", "pip3", "npm", "yarn", "brew", "apt", "apt-get",
    "gem", "cargo", "go",
}

SHELL_PROGRAMS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "python",
                  "python3", "perl", "ruby", "node", "osascript"}

# Programs whose whole job is to run another program, so the interpreter can
# be the argument rather than the command. `xargs sh -c`, `env sh -c`,
# `timeout 5 bash -c`, `sudo sh -c`: the escape is identical and the detector
# that only looked at c.program saw none of them.
LAUNCHERS = {"xargs", "env", "sudo", "doas", "nice", "ionice", "timeout",
             "nohup", "setsid", "stdbuf", "chroot", "unshare", "su",
             "watch", "parallel", "ssh", "docker", "kubectl", "flock"}

# find runs a command per match, with its own spelling for it.
FIND_ACTIONS = ("-exec", "-execdir", "-ok", "-okdir")

# ssh options that consume the next argument. Without these, the value looks
# like the destination and the destination looks like a remote command.
SSH_FLAGS_WITH_VALUES = set("bcDEeFIiJLlmOopQRSWw")


def shell_escapes(caps: Capabilities) -> list[tuple[int, str, str]]:
    """Every place this script reaches an interpreter, as (line, title, why).

    One function so the finding a reviewer reads and the number a policy acts
    on cannot disagree. Reporting an escape that no rule can count is how a
    manifest ends up describing a thing nobody can refuse: `forbid running
    "sh"` matches the program frost spawns, which for `xargs sh -c` is xargs,
    so the direct rule never fires on the indirect form.
    """
    found = []
    for c in caps.commands:
        prog = program_name(c.program)
        args = [a for a in c.args if a is not None]
        if prog in SHELL_PROGRAMS and "-c" in args:
            found.append((
                c.line, f"Shell escape via {prog} -c",
                "The text handed to -c is re-parsed as a command line, which "
                "reintroduces exactly the injection risk frost removes."))
            continue
        nested = nested_interpreter(prog, args)
        if nested:
            _ran, how, why = nested
            shell = "-c" in how or how.endswith("remote command")
            kind = "Shell escape" if shell else "Hidden command"
            found.append((c.line, f"{kind} via {how}", why))
    return found


def nested_interpreter(program: str | None,
                       args: list[str]) -> tuple[str, str, str] | None:
    """The interpreter this command reaches, if it reaches one indirectly.

    Returns (what, how, why) or None. Three shapes, ordinary to write, and
    each one hiding a command from the manifest:

      * a launcher whose arguments name an interpreter and then -c
      * find with -exec and friends, which runs a command per match
      * ssh, where everything after the destination is a remote command line

    Deliberately not exhaustive, and it cannot be: `awk` can call system(),
    `make` runs a shell for every recipe line, and a program nobody has heard
    of may take a --command flag. What it can do is catch the spellings an
    agent actually writes, and it reports the ones it is sure of rather than
    guessing at the rest. The manifest may overstate; it must never
    understate, and silence here reads as "no escape found" either way, so
    LANGUAGE.md says plainly that this list is a floor.
    """
    lowered = [a.lower() for a in args]

    if program == "find":
        for action in FIND_ACTIONS:
            if action in lowered:
                where = lowered.index(action)
                ran = args[where + 1] if where + 1 < len(args) else "a command"
                base = ran.rsplit("/", 1)[-1].lower()
                if base in SHELL_PROGRAMS and "-c" in lowered[where + 1:]:
                    return (ran, f"find {action} {base} -c",
                            f"find runs {base} once per match, and the text "
                            f"handed to -c is re-parsed as a command line.")
                # No shell is involved in the plain form: find execs the
                # program directly. The problem is different and still real.
                return (ran, f"find {action}",
                        f"find runs {ran} once for every match, with "
                        f"arguments that come from the filesystem rather "
                        f"than from this script. {ran} never appears in the "
                        f"manifest as a program this script runs.")
        return None

    if program == "ssh":
        # The first non-flag argument is the destination; anything after it is
        # a command line the remote shell parses. Flags that take a value have
        # to be skipped along with their value, or `ssh -p 22 host` reads the
        # port as the destination and the host as a remote command.
        rest, skip = [], False
        for arg in args:
            if skip:
                skip = False
                continue
            if arg.startswith("-"):
                skip = len(arg) == 2 and arg[1] in SSH_FLAGS_WITH_VALUES
                continue
            rest.append(arg)
        if len(rest) > 1:
            return (rest[1], "ssh remote command",
                    "everything after the destination is handed to a shell "
                    "on the other machine, which parses it. None of frost's "
                    "guarantees apply over there.")
        return None

    if program in LAUNCHERS:
        for i, arg in enumerate(lowered):
            base = arg.rsplit("/", 1)[-1]
            if base in SHELL_PROGRAMS and "-c" in lowered[i + 1:]:
                return (base, f"{program} {base} -c",
                        f"{program} runs {base} for you, and the text handed "
                        f"to -c is re-parsed as a command line. The same "
                        f"escape as {base} -c, reached through an argument "
                        f"instead of the program name.")
    return None

SYSTEM_PREFIXES = ("/etc", "/usr", "/bin", "/sbin", "/boot", "/var/lib",
                   "/System", "/Library", "/private/etc", "/opt")

SECRET_PATHS = ("*/.ssh/*", "*/.aws/*", "*/.gnupg/*", "*/.netrc",
                "*/.env", "*/credentials*", "*/id_rsa*", "*/id_ed25519*",
                "*.pem", "*.key")

SECRET_ENV = {"GITHUB_TOKEN", "GH_TOKEN", "AWS_SECRET_ACCESS_KEY",
              "AWS_SESSION_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
              "NPM_TOKEN", "SLACK_TOKEN", "STRIPE_SECRET_KEY",
              "DATABASE_URL", "SECRET_KEY", "PRIVATE_KEY"}

# Variables that decide which binary or library a later command actually gets.
# Setting one of these turns every subsequent `run` into something the reader
# cannot resolve by reading the program name.
LOADER_ENV = {"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
              "DYLD_LIBRARY_PATH", "PYTHONPATH", "NODE_OPTIONS", "PERL5LIB",
              "RUBYOPT", "GEM_PATH", "CLASSPATH", "IFS", "BASH_ENV", "ENV"}


@dataclass
class Finding:
    severity: str          # danger | caution | note
    title: str
    detail: str
    line: int
    source: str = "built-in"


def resolved_path(path: str) -> str:
    """An absolute path as the kernel will read it, for matching and sorting.

    `/tmp/../etc/hosts` is /etc/hosts and `//etc/hosts` is too. Matched as
    written, the first was classed as temporary and neither was caught by
    `forbid writing to "/etc/*"`. Only absolute paths: a relative one depends
    on a folder that is not known until the script runs, and `~` is not a
    directory normpath understands.
    """
    if not path or not path.startswith("/"):
        return path
    return "/" + posixpath.normpath(path).lstrip("/")


def matches_path(path: str, pattern: str) -> bool:
    return (fnmatch.fnmatchcase(path, pattern)
            or fnmatch.fnmatchcase(resolved_path(path), pattern))


def classify_path(path: str | None) -> str:
    if path is None:
        return "runtime"
    path = resolved_path(path)
    if path.startswith(SYSTEM_PREFIXES):
        return "system"
    if path.startswith(("/tmp", "/var/tmp", "/private/tmp")):
        return "temporary"
    if path.startswith(("~", "/Users", "/home")):
        return "home"
    if path.startswith("/dev"):
        return "device"
    if path.startswith("/"):
        return "absolute"
    return "relative"


def has_glob(text: str) -> bool:
    return text is not None and any(ch in text for ch in "*?[")


def find_dangers(caps: Capabilities) -> list[Finding]:
    """Checks that run with no policy file, on every script."""
    out = []

    for line, title, why in shell_escapes(caps):
        out.append(Finding("danger", title, why, line))

    for line, _kind, name in caps.dead:
        out.append(Finding(
            "caution", "Code after the script has already stopped",
            f"Nothing here runs: the block ends at the {name} above it. "
            f"A statement written after one is a statement somebody expected "
            f"to happen.", line))

    # Computed from the whole program, not per file. A handler defined in a
    # module and called from the entry script is used, and answering that
    # per file reported every exported handler as dead.
    called = set(caps.handlers_called)
    for name, line in caps.handlers_defined:
        if name not in called:
            out.append(Finding(
                "note", f"The handler {name!r} is never called",
                "Defined and used nowhere in this program. Harmless on its "
                "own, and one of the clearest signs that a script contains "
                "more than anybody intended.", line))

    read = set(caps.names_read)
    for name, line in caps.names_written:
        if name not in read:
            out.append(Finding(
                "note", f"{name!r} is set and never read",
                "The value is computed and dropped. Either something meant "
                "to use it does not, or it should not be there.", line))

    for line, kind, escapable in caps.loops:
        if escapable:
            continue
        out.append(Finding(
            "danger", f"A loop that cannot end (repeat {kind})",
            "Nothing in the body exits the loop, quits, or returns, so this "
            "runs until something outside stops it. A loop is not a "
            "capability, so without this the script reports as doing nothing "
            "observable. Use `--deadline` to bound the whole run.",
            line))

    for c in caps.commands:
        prog = program_name(c.program)
        args = [a for a in c.args if a is not None]
        lowered = [a.lower() for a in args]

        if prog in ("rm", "rmdir"):
            flags = "".join(a for a in lowered if a.startswith("-"))
            recursive = "r" in flags
            forced = "f" in flags
            if recursive and forced:
                out.append(Finding(
                    "danger", "Recursive forced delete",
                    "rm -rf removes a whole tree without confirming and "
                    "without reporting what it removed.", c.line))
            elif recursive:
                out.append(Finding(
                    "caution", "Recursive delete",
                    "rm -r removes a directory and everything under it.",
                    c.line))
            if any(has_glob(a) for a in args):
                out.append(Finding(
                    "danger", "Delete with a wildcard",
                    "The set of files removed depends on what happens to be "
                    "on disk at the time, so it cannot be checked here.",
                    c.line))

        if prog in ("sudo", "doas", "su"):
            out.append(Finding(
                "danger", "Elevated privileges",
                "Everything after this point runs as another user, outside "
                "anything this audit can see.", c.line))

        if prog == "chmod" and any(a in ("777", "-R", "a+rwx") for a in args):
            out.append(Finding(
                "danger", "Permissive or recursive permission change",
                "Making files world-writable lets any local user modify them.",
                c.line))

        if prog in ("dd", "mkfs", "fdisk", "diskutil", "shutdown", "reboot"):
            out.append(Finding(
                "danger", f"Destructive system command ({prog})",
                "This can overwrite or unmount storage devices.", c.line))

        if prog in NETWORK_PROGRAMS:
            targets = [a for a in args if "://" in a or a.count(".") >= 2]
            where = f" ({targets[0]})" if targets else ""
            out.append(Finding(
                "note", f"Reaches the network via {prog}{where}",
                "Data can leave this machine, and the result depends on a "
                "system you do not control.", c.line))
            if not c.timeout:
                out.append(Finding(
                    "caution", f"No timeout on {prog}",
                    "A network command with no deadline can hang the script "
                    "indefinitely.", c.line))

        if prog is None:
            out.append(Finding(
                "caution", "Program name built at runtime",
                "Which program runs cannot be determined before the script "
                "starts, so it cannot be checked here.", c.line))

        if not c.checked and not c.in_pipe and not c.result_examined:
            out.append(Finding(
                "caution", f"Failure ignored ({c.program or 'runtime name'})",
                "This was written as 'try to run' but the result is never "
                "examined, so a failure passes silently.", c.line))

    # remote code execution: a network fetch piped into an interpreter
    pipe_progs = [program_name(c.program) for c in caps.commands
                  if c.in_pipe]
    if any(p in NETWORK_PROGRAMS for p in pipe_progs) and \
            any(p in SHELL_PROGRAMS for p in pipe_progs):
        line = next(c.line for c in caps.commands
                    if c.in_pipe and program_name(c.program) in SHELL_PROGRAMS)
        out.append(Finding(
            "danger", "Downloaded code piped into a shell",
            "Whatever the server returns is executed. The script's behaviour "
            "is decided by a remote host.", line))

    for path, line in caps.writes:
        if classify_path(path) == "system":
            out.append(Finding(
                "danger", f"Writes to a system location ({path})",
                "Changes here affect every user and survive the script.", line))

    for path, line in caps.deletes:
        if classify_path(path) == "system":
            out.append(Finding(
                "danger", f"Deletes from a system location ({path})",
                "Removing system files can leave the machine unbootable.",
                line))

    for variable, line in caps.env_reads:
        if variable in SECRET_ENV:
            out.append(Finding(
                "caution", f"Reads a secret from the environment ({variable})",
                "This environment variable normally holds a token or key.",
                line))

    for variable, line in caps.env_writes:
        if variable in LOADER_ENV:
            out.append(Finding(
                "danger", f"Changes how programs are found or "
                f"loaded ({variable})",
                "Every command run after this resolves through the new value, "
                "so a program named later in the script need not be the one "
                "the reader expects.", line))
        elif variable is None:
            out.append(Finding(
                "caution", "Sets an environment variable named at runtime",
                "Which variable is set cannot be determined before the "
                "script runs.", line))
        elif variable in SECRET_ENV:
            out.append(Finding(
                "caution", f"Sets a credential in the environment ({variable})",
                "Every child process started afterwards inherits it.", line))

    for where, what, line in caps.secret_releases:
        if where == "argument":
            out.append(Finding(
                "caution", f"A secret is passed to {what or 'a program'} as "
                           f"an argument",
                "Command-line arguments are visible to every other process on "
                "the machine while it runs. Prefer 'reading <secret>', which "
                "puts it on the program's standard input.", line))
        elif where == "file":
            out.append(Finding(
                "danger", f"A secret is written to {what or 'a file'}",
                "The value leaves the process in the clear and stays on disk "
                "after the script ends.", line))
        elif where == "environment":
            out.append(Finding(
                "caution", f"A secret is put into the environment ({what})",
                "Every child process started afterwards inherits it, "
                "including ones started for unrelated reasons.", line))
        if what in NETWORK_PROGRAMS:
            out.append(Finding(
                "danger", f"A secret is handed to {what}",
                "This program reaches the network, so the credential can "
                "leave the machine.", line))

    for path, line in caps.folder_changes:
        if path is None:
            out.append(Finding(
                "caution", "Changes the working folder to a runtime path",
                "Every relative path after this points somewhere that cannot "
                "be determined ahead of time.", line))

    flagged_secret_lines = set()
    for line, fragments in caps.read_fragments:
        joined = "".join(fragments)
        if any(fnmatch.fnmatchcase(joined, p) or
               any(fnmatch.fnmatchcase(f, p) for f in fragments)
               for p in SECRET_PATHS):
            flagged_secret_lines.add(line)
            out.append(Finding(
                "danger", "Reads credentials",
                "This path points at a file that usually holds keys or "
                "tokens.", line))

    for path, program, line in caps.credential_arguments:
        network = program_name(program) in NETWORK_PROGRAMS
        out.append(Finding(
            "danger" if network else "caution",
            f"Hands credentials to {program} ({path})",
            "This path usually holds keys or tokens, and this program "
            + ("can send them to another machine." if network else
               "is given it to read."), line))

    # Exfiltration: the script reads secrets (files or sensitive env vars)
    # AND reaches the network. Either alone is normal; together, on a script
    # you did not write, is the shape of a supply-chain attack.
    reads_secrets = (bool(flagged_secret_lines)
                     or bool(caps.credential_arguments)
                     or any(n in SECRET_ENV for n, _ in caps.env_reads))
    net_lines = [c.line for c in caps.commands
                 if program_name(c.program) in NETWORK_PROGRAMS]
    if reads_secrets and net_lines:
        out.append(Finding(
            "danger", "Secrets read, then the network is contacted",
            "This script reads credentials and also sends data over the "
            "network. On a script you did not write yourself, that is the "
            "pattern of data theft.", min(net_lines)))

    out.sort(key=lambda f: (f.line,
                            {"danger": 0, "caution": 1, "note": 2}[f.severity]))
    return out


# ------------------------------------------------------- effect summary

def _count(items: Sequence[object], noun: str) -> str:
    n = len(items)
    return f"{n} {noun}" + ("" if n == 1 else "s")


def exit_statuses(caps: Capabilities) -> list[str]:
    """Every status the script can quit with, the unreadable one last.

    `quit with status n` has no literal to report. Sorting that absence in
    among the strings is a TypeError, and the auditor is not allowed one.
    """
    known = sorted({c for c, _ in caps.exit_codes if c is not None})
    if any(c is None for c, _ in caps.exit_codes):
        known.append("(built at runtime)")
    return known


def summarise(caps: Capabilities) -> str:
    """One paragraph: what will this script actually do?"""
    parts = []

    programs = sorted({c.program for c in caps.commands if c.program})
    if programs:
        shown = ", ".join(programs[:4])
        more = f" and {len(programs) - 4} more" if len(programs) > 4 else ""
        parts.append(f"runs {shown}{more}")

    net = sorted({c.program for c in caps.commands
                  if c.program and program_name(c.program) in NETWORK_PROGRAMS})
    if net:
        hosts = sorted({h for h, _ in caps.reaches if h != RUNTIME_HOST})
        where = f" ({', '.join(hosts[:3])})" if hosts else ""
        parts.append(f"reaches the internet using {', '.join(net)}{where}")

    if caps.reads:
        scopes = sorted({classify_path(p) for p, _ in caps.reads})
        parts.append(f"reads {_count(caps.reads, 'file')} "
                     f"({', '.join(scopes)})")
    if caps.writes:
        scopes = sorted({classify_path(p) for p, _ in caps.writes})
        parts.append(f"writes {_count(caps.writes, 'file')} "
                     f"({', '.join(scopes)})")
    if caps.deletes:
        parts.append(f"deletes {_count(caps.deletes, 'file')}")
    if caps.env_reads:
        parts.append(f"reads {_count(caps.env_reads, 'environment variable')}")
    if caps.env_writes:
        names = sorted({n for n, _ in caps.env_writes if n})
        shown = f" ({', '.join(names)})" if names else ""
        parts.append(
            f"sets {_count(caps.env_writes, 'environment variable')}{shown}")
    if caps.folder_changes:
        parts.append("changes the working folder")
    if caps.waits:
        known = [sec for sec, _, _ in caps.waits if sec is not None]
        repeats = any(rep for _, _, rep in caps.waits)
        if len(known) == len(caps.waits):
            total = format_duration(sum(known))
            parts.append(f"waits at least {total}" if repeats
                         else f"waits {total}")
        else:
            parts.append(f"waits, at {_count(caps.waits, 'point')}")
    if caps.secret_reads:
        named = sorted({n for n, _, _ in caps.secret_reads if n})
        shown = f" ({', '.join(named)})" if named else ""
        parts.append(f"reads {_count(caps.secret_reads, 'secret')}{shown}")
    if caps.secret_releases:
        parts.append(
            f"lets a secret leave the process in "
            f"{_count(caps.secret_releases, 'place')}")

    if not parts:
        return "This script does nothing observable outside itself."

    codes = exit_statuses(caps)
    tail = ""
    if codes:
        tail = ". It can exit with status " + ", ".join(codes)

    body = parts[0] if len(parts) == 1 else \
        ", ".join(parts[:-1]) + ", and " + parts[-1]
    return f"This script {body}{tail}."


def verdict(findings: list[Finding],
            policy_findings: list[PolicyFinding] | tuple[Any, ...] = ()) -> str:
    blocked = [f for f in policy_findings if f[0] == "forbid"]
    if blocked:
        return "blocked"
    if any(f.severity == "danger" for f in findings):
        return "dangerous"
    if any(f.severity == "caution" for f in findings):
        return "caution"
    return "clean"
