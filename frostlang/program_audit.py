"""Auditing a whole program, and enforcing what each import allows.

The invariant single-file frost had for free: the tree you audit is the
program you run, and the audit sees all of it. With modules that has to be
maintained deliberately, which is what this does.

Two properties matter, and they pull in opposite directions.

**Nothing hides.** Capabilities are gathered over the transitive closure, not
the entry file, and each one is attributed to the file it came from and the
import it arrived through. A reviewer must be able to see that a `psql` in
the manifest belongs to `lib/db.frost` and got there via line 8. The existing
traversal already does the hard part: it recurses into handler bodies, so a
module's handlers are audited whether or not anything calls them, which is
the sound direction.

**Nothing widens quietly.** An import declares a ceiling, and the module is
refused if it exceeds it. That is `--policy` pointed inward, and it buys the
property that makes single-file review survive multi-file code: reading only
the entry script gives a sound upper bound on what the whole program can do.
It also means a shared module that later grows a `curl` call breaks the build
at the import site rather than silently appearing in someone's manifest,
which is the supply-chain shape you become exposed to the moment modules can
be shared at all.

Taint is per file. A `token` in one file and an unrelated `token` in another
are different variables, and treating them as one node produces both false
positives and, through a shadowed handler, false negatives. Secrets cross a
file boundary only where data does: through the arguments of a handler call.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import dataclasses
import fnmatch
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import ast as A
from . import modules as M
from .audit import (
    Capabilities,
    Command,
    Finding,
    audit,
    names_in,
    secret_sources,
    tainted_names,
)

if TYPE_CHECKING:
    from .modules import Ceiling, Program



@dataclass
class FileCapabilities:
    """One file's capabilities, and how the program reached it."""
    path: str
    caps: Capabilities
    # (importer, line) chain from the entry script. Empty for the entry.
    via: list[tuple[str, int]] = field(default_factory=list)

    @property
    def arrival(self) -> str:
        if not self.via:
            return ""
        importer, line = self.via[-1]
        return f"via {importer}:{line}"


@dataclass
class ProgramCapabilities:
    """Every file's capabilities, plus one merged view for the old consumers."""
    files: list[FileCapabilities] = field(default_factory=list)
    merged: Capabilities = field(default_factory=Capabilities)

    def by_path(self, path: str) -> FileCapabilities | None:
        for entry in self.files:
            if entry.path == path:
                return entry
        return None

    def origin_of_command(self, command: Command) -> FileCapabilities | None:
        for entry in self.files:
            if any(c is command for c in entry.caps.commands):
                return entry
        return None


# ------------------------------------------------------------------ taint

def cross_file_taint(program: Program,
                     tables: dict[str, dict[str, A.HandlerDef]]) -> dict[str, set[str]]:
    """Per-file tainted names, propagated across handler calls only.

    A secret leaves its file exactly where data does: as an argument to a
    handler defined elsewhere. Everything else stays local, so two variables
    that merely share a name stay separate.

    Deliberately over-approximate at the boundary, if any argument carries a
    secret, every parameter of the callee is treated as carrying one. Erring
    towards reporting is the right direction for a manifest.
    """
    tainted = {path: tainted_names(module.tree)
               for path, module in program.modules.items()}

    home = M.owning_file(program)

    for _ in range(len(program.modules) + 2):        # to a fixed point
        grew = False
        for path, module in program.modules.items():
            for call in A.walk(module.tree):
                if not isinstance(call, (A.Call, A.FuncCall)):
                    continue
                handler = tables[path].get(call.name)
                if handler is None:
                    continue
                callee = home.get(id(handler))
                if callee is None:
                    continue
                carries = any(
                    secret_sources(arg) or names_in(arg) & tainted[path]
                    for arg in call.args)
                if not carries:
                    continue
                for parameter in handler.params:
                    if parameter not in tainted[callee]:
                        tainted[callee].add(parameter)
                        grew = True
        if not grew:
            break
    return tainted


# ------------------------------------------------------------- the audit

def merge(into: Capabilities, other: Capabilities) -> Capabilities:
    """Combine one file's capabilities into the running total.

    Derived from the dataclass rather than a hand-written list of field
    names. The list version silently dropped any capability added later,
    `waits` was collected correctly, survived the single-file audit, and
    vanished from `--explain`, because nobody remembers to edit a tuple in a
    different module. A manifest that quietly omits a capability is the one
    failure this whole program cannot afford.
    """
    for f in dataclasses.fields(other):
        value = getattr(other, f.name)
        if isinstance(value, list):
            getattr(into, f.name).extend(value)
        elif isinstance(value, int):
            setattr(into, f.name, getattr(into, f.name) + value)
        else:                                     # pragma: no cover
            raise TypeError(
                f"merge does not know how to combine {f.name} "
                f"({type(value).__name__}); teach it before adding the field")
    return into


def audit_program(program: Program) -> ProgramCapabilities:
    """Capabilities over the transitive closure, attributed to their file."""
    tables = M.handler_tables(program)
    tainted = cross_file_taint(program, tables)

    result = ProgramCapabilities()
    for path in program.order:                      # dependencies first
        module = program.modules[path]
        caps = audit(module.tree, handlers=tables[path],
                     tainted=tainted[path])
        via = _shortest_import_chain(program, path)
        result.files.append(FileCapabilities(path, caps, via))
        merge(result.merged, caps)
    return result


def _shortest_import_chain(program: Program,
                           path: str) -> list[tuple[str, int]]:
    """How the entry script reaches `path`, as (importer, line) steps."""
    if path == program.entry:
        return []
    queue: list[tuple[str, list[tuple[str, int]]]] = [(program.entry, [])]
    seen = {program.entry}
    while queue:
        current, chain = queue.pop(0)
        for imported, line, _, _ in program.modules[current].imports:
            step = chain + [(current, line)]
            if imported == path:
                return step
            if imported not in seen:
                seen.add(imported)
                queue.append((imported, step))
    return []


# ---------------------------------------------------------- the ceiling

def _allowed(subject: str | None, patterns: list[str]) -> bool:
    if subject is None:
        return False                      # unknowable is never within a limit
    return any(fnmatch.fnmatchcase(subject, p) for p in patterns)


def check_ceiling(path: str, caps: Capabilities, ceiling: Ceiling | None,
                  line: int, importer: str,
                  through: str | None = None) -> list[Finding]:
    """Everything a module does that its import did not allow.

    Default-deny: with no `which may`, a module may compute and nothing else.
    A capability built at runtime always exceeds a ceiling, because a limit
    that cannot be checked is not a limit.

    `through` names the module the import actually mentions, when `path` is
    something further down the graph. Saying only that `app.frost:1` forbids
    what `lib/deep.frost` does would send a reader to an import that never
    names that file.
    """
    ceiling = ceiling or M.Ceiling()
    out = []

    def refuse(what: str, detail: str, at: int) -> None:
        reached = (f" {path} is reached through {through}."
                   if through and through != path else "")
        out.append(Finding(
            "danger",
            f"{path} may not {what}",
            f"{detail} The import at {importer}:{line} allows: "
            f"{ceiling.describe()}.{reached}",
            at))

    for command in caps.commands:
        if not _allowed(command.program, ceiling.programs):
            named = command.program or "a program chosen at runtime"
            refuse(f"run {named}",
                   "The module runs it, but the import does not allow it.",
                   command.line)

    for _kind, entries, patterns, verb in (
            ("read", caps.reads, ceiling.reads, "read"),
            ("write", caps.writes, ceiling.writes, "write to"),
            ("delete", caps.deletes, ceiling.deletes, "delete")):
        for target, at in entries:
            if not _allowed(target, patterns):
                named = target or "a path built at runtime"
                refuse(f"{verb} {named}",
                       "The module touches it, but the import does not "
                       "allow it.", at)

    for name, at in caps.env_writes:
        if not _allowed(name, ceiling.env):
            refuse(f"set {name or 'a variable named at runtime'}",
                   "The module sets it, and every child process started "
                   "afterwards inherits it.", at)

    for name, _source, at in caps.secret_reads:
        if not _allowed(name, ceiling.secrets):
            refuse(f"read the secret {name or '(named at runtime)'}",
                   "The module reads a credential the import did not grant.",
                   at)

    if caps.folder_changes and not ceiling.change_folder:
        refuse("change the working folder",
               "Every relative path afterwards means something else.",
               caps.folder_changes[0][1])

    return out


def _reachable(program: Program, path: str,
               seen: set[str] | None = None) -> set[str]:
    """`path` and everything reachable from it. The graph is a DAG, so this
    terminates; cycles are refused when the program is loaded."""
    seen = set() if seen is None else seen
    if path in seen or path not in program.modules:
        return seen
    seen.add(path)
    for imported, _, _, _ in program.modules[path].imports:
        _reachable(program, imported, seen)
    return seen


def check_all_ceilings(program: Program,
                       program_caps: ProgramCapabilities) -> list[Finding]:
    """Every ceiling violation in the program, in file order.

    A ceiling constrains the whole subtree an import pulls in, not just the
    file it names. Checking only the named file left the guarantee with a hole
    exactly one level deep: a module that was allowed to run `psql` could
    import a second module that runs `curl`, and nothing objected, so the
    upper bound a reviewer got from the entry file was not an upper bound at
    all. Every capability that arrives because of an import is checked against
    the ceiling that import declared, however far down it actually lives.
    """
    out = []
    for module in program.modules.values():
        for imported, line, _, ceiling in module.imports:
            for path in sorted(_reachable(program, imported)):
                entry = program_caps.by_path(path)
                if entry is None:                   # pragma: no cover
                    continue
                out.extend(check_ceiling(path, entry.caps, ceiling, line,
                                         module.path, through=imported))
    return sorted(out, key=lambda f: (f.line, f.title))


# ------------------------------------------------------------- provenance

def describe_program(program: Program,
                     program_caps: ProgramCapabilities) -> str:
    """The manifest, with each capability attributed to where it came from.

    A capability that arrived through an import has to say so. Otherwise a
    reviewer reading the manifest cannot tell which file to go and read.
    """
    from .audit import describe

    if len(program_caps.files) == 1:
        return describe(program_caps.merged)

    sections = []
    for entry in program_caps.files:
        text = describe(entry.caps)
        if text == "This script does nothing observable.":
            continue
        header = entry.path
        if entry.via:
            importer, line = entry.via[-1]
            header += f"   (imported by {importer}:{line})"
        sections.append(header + "\n" + "\n".join(
            "  " + line if line else "" for line in text.split("\n")))

    if not sections:
        return "This program does nothing observable."
    return "\n\n".join(sections)
