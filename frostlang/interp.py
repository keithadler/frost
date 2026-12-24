"""Tree-walking interpreter for frost.

Two rules do most of the safety work here:

1. Arguments are a list, never a string. Nothing built at runtime is ever
   re-parsed as syntax, so there is no injection surface.
2. `run` aborts the script on a non-zero exit unless it was written as
   `try to run`. Pipes report failure if ANY stage fails, not just the last.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import contextlib
import datetime
import errno
import fnmatch
import hmac
import math
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from typing import IO, TYPE_CHECKING, Any, NoReturn, TextIO

from . import ast as A
from . import structured as S
from .sealed import (
    Sealed,
    Span,
    Value,
    first_sealed,
    is_sealed,
    reveal,
    seal_like,
)

if TYPE_CHECKING:
    from .audit import HostRules
    from .journal import Journal
    from .keystore import Keystore
    from .modules import Program
    from .sandbox import Sandbox


class FrostError(Exception):
    def __init__(self, msg: str, line: int | None = None,
                 hint: str | None = None) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line
        self.hint = hint
        # Names that do exist, for a "did you mean" about one that does not.
        self.candidates: list[str] = []


TIMEOUT_STATUS = 124


def not_startable(program: str, e: OSError, line: int) -> FrostError:
    """An OSError from the spawn itself, other than a missing program.

    The usual one is a file marked executable with no `#!` line, which the
    kernel refuses with ENOEXEC. That reached the terminal as a traceback.
    """
    hint = None
    if e.errno == errno.ENOEXEC:
        hint = "give the file a first line such as #!/bin/sh"
    return FrostError(f"{program!r} could not be started: {e.strerror}",
                      line, hint=hint)


def run_capped(argv: list[str], cwd: str, env: dict[str, str],
               input_text: str | None, timeout: float | None,
               cap: int) -> tuple[str, str, int, bool]:
    """`subprocess.run` with a byte ceiling the child cannot talk past.

    Returns (stdout, stderr, returncode, overflowed). When the two streams
    together pass `cap` the child is killed and `overflowed` is true: the
    partial output still comes back, because the caller decides whether an
    overrun is fatal and a truncated answer is more use than none when it is
    not.

    Both pipes are drained by their own thread. Reading one to exhaustion
    before starting the other deadlocks as soon as the child fills the pipe it
    is not being read from, which is exactly the case a volume limit exists
    for.
    """
    import threading

    proc = subprocess.Popen(
        argv, cwd=cwd, env=env,
        stdin=subprocess.PIPE if input_text is not None else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    seen: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
    counted = [0]
    over = threading.Event()
    lock = threading.Lock()

    def drain(stream: IO[bytes], key: str) -> None:
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                with lock:
                    counted[0] += len(chunk)
                    total = counted[0]
                seen[key].append(chunk)
                if total > cap:
                    over.set()
                    with contextlib.suppress(OSError):
                        proc.kill()
                    break
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(OSError):
                stream.close()

    def feed(stream: IO[bytes], text: str) -> None:
        try:
            stream.write(text.encode())
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(OSError):
                stream.close()

    workers = [threading.Thread(target=drain, args=(proc.stdout, "stdout")),
               threading.Thread(target=drain, args=(proc.stderr, "stderr"))]
    if input_text is not None:
        workers.append(threading.Thread(target=feed,
                                        args=(proc.stdin, input_text)))
    for w in workers:
        w.daemon = True
        w.start()

    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        for w in workers:
            w.join(timeout=1)
        raise
    for w in workers:
        w.join(timeout=5)

    def text(key: str) -> str:
        return b"".join(seen[key]).decode(errors="replace").replace(
            "\r\n", "\n")

    return text("stdout"), text("stderr"), code, over.is_set()


class DeadlineExceeded(FrostError):
    """The run used its whole budget.

    A distinct type because it is not the script being wrong. `within` bounds
    one command and a policy can bound how many there are, but neither touches
    a loop doing arithmetic, which is the cheapest way for a generated script
    to wedge a runner and the one that reports as doing nothing observable.
    """


class VolumeExceeded(FrostError):
    """The run moved more data than it was allowed to.

    Distinct from the script being wrong, for the same reason
    DeadlineExceeded is: a deadline bounds how long a command may take and
    says nothing about a command that answers instantly with a gigabyte. One
    `cat` of the wrong file fills memory long before any clock runs out.

    Enforced by reading the child's output as it arrives and killing it at the
    ceiling, not by measuring what was captured. Measuring afterwards would
    report the overrun accurately and prevent nothing, which is the shape of a
    limit that exists to be quoted rather than to hold.
    """


class QuitSignal(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


class ExitRepeatSignal(Exception):
    pass


class NextRepeatSignal(Exception):
    pass


class ReturnSignal(Exception):
    def __init__(self, value: Value) -> None:
        self.value = value


# ------------------------------------------------------------------ chunking

def as_chunks(value: Value, kind: str) -> list[Value]:
    if kind == "match":
        # Match groups are already a list; anything else is a single group.
        return list(value) if isinstance(value, list) else [to_text(value)]
    if isinstance(value, list):
        if kind == "item":
            return list(value)
        value = "\n".join(str(v) for v in value)
    text = to_text(value)
    if kind == "character":
        return list(text)
    if kind == "word":
        return text.split()
    if kind == "line":
        if text == "":
            return []
        return text.split("\n")
    if kind == "item":
        if text == "":
            return []
        return [p.strip() for p in text.split(",")]
    raise FrostError(f"unknown chunk kind {kind!r}")


def as_list(value: Value) -> list[Value]:
    """Any value as a list. Text becomes its lines, which is the shape a
    command's output already has."""
    if isinstance(value, list):
        return list(value)
    text = to_text(value)
    return text.split("\n") if text else []


def sort_key(items: list[Value]) -> Callable[[Value], Any]:
    """Numeric order when everything is a number, alphabetical otherwise.

    Sorting ["10", "9"] lexically puts 10 first, which is never what anyone
    means when the values came out of a counter.
    """
    if items and all(is_numberish(i) for i in items):
        return to_number
    return to_text


def join_chunks(parts: list[str], kind: str) -> str:
    if kind == "character":
        return "".join(parts)
    if kind == "word":
        return " ".join(parts)
    if kind == "line":
        return "\n".join(parts)
    if kind == "item":
        return ", ".join(parts)
    if kind == "match":
        return ", ".join(parts)
    return "".join(parts)


# ------------------------------------------------------------------ coercion

def to_text(v: Value) -> str:
    """Every path in the language reaches text through here.

    That is what makes redaction total rather than a list of places somebody
    remembered: a sealed value stringifies to its marker, so `put`, joining,
    `--trace`, error messages and the scratchpad all redact without knowing
    secrets exist. Use `reveal()` at a boundary where a program needs the
    plaintext; never here.
    """
    if v is None:
        return ""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, Sealed):
        return v.marker
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, dict):
        return to_text(S.record_text(v))
    if isinstance(v, list):
        return "\n".join(to_text(x) for x in v)
    return str(v)


def to_argument(v: Value) -> str:
    """Text for a place a program genuinely needs the plaintext."""
    if isinstance(v, Sealed):
        return v.reveal()
    if isinstance(v, list):
        return "\n".join(to_argument(x) for x in v)
    return to_text(v)


# What counts as a number when it arrives as text. Python's own int() and
# float() also take "inf", "nan", "1_000" and digits from other scripts, so
# "Infinity" compared equal to "inf", "nan" was not equal to itself, and
# `repeat "inf" times` escaped as an OverflowError. web/chunks.js holds the
# same pattern, because Number() is loose in different ways.
NUMBER_TEXT = re.compile(r"[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?")


def finite(value: Any, line: int | None = None) -> float:
    """A number the language can hold, or a FrostError saying why not.

    The ceiling is a float's, for ints too: past it Python keeps an exact int
    that JavaScript cannot, and a big enough one cannot even be printed.
    """
    if isinstance(value, complex):
        raise FrostError("that has no real-number answer", line)
    if isinstance(value, float):
        ok = math.isfinite(value)
    else:
        try:
            float(value)
            ok = True
        except OverflowError:
            ok = False
    if not ok:
        raise FrostError("that number is too large to work with", line)
    return value


def to_number(v: Value, line: int | None = None) -> float:
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)):
        return finite(v, line)
    text = to_text(v).strip()
    if not NUMBER_TEXT.fullmatch(text):
        raise FrostError(f"{text!r} is not a number", line)
    try:
        return finite(int(text), line)
    except ValueError:
        return finite(float(text), line)


def is_numberish(v: Value) -> bool:
    if isinstance(v, (int, float, bool)):
        return True
    return bool(NUMBER_TEXT.fullmatch(to_text(v).strip()))


def _read_clock(which: str) -> str | float:
    now = datetime.datetime.now()
    if which == "date":
        return now.strftime("%Y-%m-%d")
    if which == "time":
        return now.strftime("%H:%M:%S")
    if which == "timestamp":
        return datetime.datetime.now(datetime.UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    return time.time()          # "seconds", for measuring a duration


def human_duration(seconds: float) -> str:
    """A duration as a person would say it.

    Not `format_seconds`, which exists for timeout messages and is content to
    say "90 seconds" because that is what the author wrote. A report wants
    "1 minute 30 seconds", and reusing the timeout formatter here would make
    every elapsed time in every report read like a policy limit.
    """
    if seconds < 0:
        return "-" + human_duration(-seconds)
    if seconds == 0:
        return "0 seconds"        # "0 milliseconds" is technically true and
                                  # nobody has ever said it
    if seconds < 1:
        n = round(seconds * 1000)
        return f"{n} millisecond" + ("s" if n != 1 else "")
    whole = int(seconds)
    parts = []
    for scale, unit in ((86400, "day"), (3600, "hour"), (60, "minute"),
                        (1, "second")):
        if whole >= scale:
            n, whole = divmod(whole, scale)
            parts.append(f"{n} {unit}" + ("s" if n != 1 else ""))
    return " ".join(parts) if parts else "0 seconds"


def format_seconds(seconds: float | None) -> str:
    if seconds is None:
        return "no limit"
    if seconds < 1:
        return f"{int(seconds * 1000)} milliseconds"
    if seconds >= 60 and seconds % 60 == 0:
        minutes = int(seconds // 60)
        return f"{minutes} minute" + ("s" if minutes != 1 else "")
    n = int(seconds) if float(seconds).is_integer() else seconds
    return f"{n} second" + ("s" if n != 1 else "")


def format_bytes(size: int | None) -> str:
    """A size in the units a policy is written in, which are decimal."""
    if size is None:
        return "no limit"
    for unit, scale in (("gigabytes", 1000 ** 3), ("megabytes", 1000 ** 2),
                        ("kilobytes", 1000)):
        if size >= scale:
            shown = size / scale
            n = int(shown) if float(shown).is_integer() else round(shown, 1)
            return f"{n} {unit}"
    return f"{size} byte" + ("s" if size != 1 else "")


def truthy(v: Value) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, dict):
        return bool(v)
    if isinstance(v, (int, float)):
        return v != 0
    text = to_text(v).strip().lower()
    if text in ("true", "yes"):
        return True
    return text not in ("false", "no", "")


# --------------------------------------------------------------- interpreter

class Interpreter:
    def __init__(self, argv: list[str] | None = None, trace: bool = False,
                 cwd: str | None = None, keystore: Keystore | None = None,
                 role: str | None = None, trace_to: TextIO | None = None,
                 source: str | None = None, run_id: str | None = None) -> None:
        self.globals: dict[str, Value] = {}
        self.scopes = [self.globals]
        self.handlers: dict[str, A.HandlerDef] = {}
        self.it: Value = ""
        self.result = 0
        self.error_output: Value = ""
        self.match_groups: list[str] = []
        self.whole_match = ""
        self._each: list[Value] = []   # the item a sort key is being asked about
        # plaintext -> name, for every secret this run has revealed. A
        # program handed a credential often prints it back in an error, and
        # `put it` then writes it to a log that is kept for a year.
        self.revealed: dict[str, str] = {}
        self.argv = argv or []
        self.trace = trace or trace_to is not None
        # Where the trace goes. stderr by default; a file when the run is long
        # enough, or wedged enough, that nobody is watching a terminal.
        self.trace_to = trace_to
        # The script's own lines, so a trace says what ran rather than which
        # class implemented it. `[frost] line 5: Run` names the interpreter's
        # internals; the line somebody wrote is what they are looking for.
        self.source_lines = (source or "").split("\n")
        self.cwd = cwd or os.getcwd()
        self.env = dict(os.environ)
        # One identity for this execution, inherited by every child so a log
        # line from a program three layers down can be tied back to the run
        # that caused it.
        from . import runid as _runid
        self.run_id = run_id or _runid.generate()
        self.env[_runid.ENV_NAME] = self.run_id
        # `ensure` blocks, run in reverse at exit.
        self.cleanups: list[tuple[list[A.Node], str | None]] = []
        # `the standard input`, read once and kept.
        self._stdin_text: str | None = None
        self.keystore = keystore
        self.role = role
        # Handler names resolve in the file that defines the code doing the
        # calling, not in one flat table. A flat table lets an entry script's
        # handler capture a call made inside a module, which is a hijack
        # rather than a hygiene problem.
        # A Recorder writes down every effect; a Player serves them back and
        # performs none. None means run normally.
        self.journal: Journal | None = None
        # A capability boundary the operating system holds for children, and
        # this interpreter holds for its own file operations. None means the
        # script runs with whatever permissions frost itself has.
        self.sandbox: Sandbox | None = None
        # (forbidden, allowed) from the policy, when the caller asked for host
        # rules to be enforced at spawn as well as read before the run. None
        # means the static check is the only one, which is the default.
        self.host_rules: HostRules | None = None
        # A monotonic instant after which the run stops, or None. Checked
        # often enough that a tight loop cannot outrun it and rarely enough
        # that reading the clock is not the program.
        self.deadline: float | None = None
        # {"output": bytes, "command": bytes, "written": bytes}, from the
        # policy and the flags. Empty means unlimited, which is the default:
        # a limit nobody set is not a limit frost invents.
        self.volume: dict[str, int] = {}
        self.bytes_out = 0
        self.bytes_written = 0
        self._ticks = 0
        # file -> {name: HandlerDef}
        self.handler_tables: dict[str, dict[str, A.HandlerDef]] = {}
        # id(HandlerDef) -> defining file
        self.handler_home: dict[int, str] = {}
        # Whose table calls resolve in.
        self.current_file: str | None = None

    @staticmethod
    def compile_pattern(pattern: str, line: int) -> re.Pattern[str]:
        try:
            return re.compile(pattern)
        except re.error as e:
            raise FrostError(
                f"that is not a valid pattern: {e}", line,
                hint="patterns use standard regular expression syntax; "
                     'for simple filename matching use: is like "*.txt"')

    def record_match(self, m: re.Match[str] | None) -> bool:
        if m is None:
            self.match_groups = []
            self.whole_match = ""
            return False
        self.match_groups = [g if g is not None else "" for g in m.groups()]
        self.whole_match = m.group(0)
        return True

    # -- scope helpers

    @property
    def scope(self) -> dict[str, Value]:
        return self.scopes[-1]

    def get_var(self, name: str, line: int) -> Value:
        if name in self.scope:
            return self.scope[name]
        if name in self.globals:
            return self.globals[name]
        raise FrostError(f"there is no variable named {name!r}", line,
                         hint="assign it first with:  put ... into " + name)

    def set_var(self, name: str, value: Value) -> None:
        self.scope[name] = value

    def read_target(self, target: A.VarTarget | A.GlobalTarget,
                    line: int) -> Value:
        """Current value of an assignment target."""
        if isinstance(target, A.GlobalTarget):
            if target.name not in self.globals:
                raise FrostError(
                    f"there is no global named {target.name!r}", line,
                    hint="a global is created by assigning to it at the top "
                         "level, or with:  put ... into the global "
                         + target.name)
            return self.globals[target.name]
        return self.get_var(target.name, line)

    def write_target(self, target: A.VarTarget | A.GlobalTarget,
                     value: Value) -> None:
        if isinstance(target, A.GlobalTarget):
            self.globals[target.name] = value
        else:
            self.set_var(target.name, value)

    # -- entry points

    def install(self, program: Program) -> Interpreter:
        """Bind a loaded multi-file program before running its entry script.

        Each file gets its own name table, and every handler remembers where
        it was defined, so a call inside a module resolves against that
        module rather than against whatever the entry script happens to have.
        """
        from . import modules as M
        self.handler_tables = M.handler_tables(program)
        self.handler_home = M.owning_file(program)
        self.current_file = program.entry
        self.handlers = dict(self.handler_tables[program.entry])
        return self

    def run_program(self, stmts: list[A.Node]) -> int:
        for s in stmts:
            if isinstance(s, A.HandlerDef):
                self.handlers[s.name] = s
        body = [s for s in stmts
                if not isinstance(s, (A.HandlerDef, A.Use))]

        status, failure = 0, None
        try:
            self.exec_block(body)
        except QuitSignal as q:
            status = q.status
        except ReturnSignal:
            status = 0
        except FrostError as e:
            failure = e
        except KeyboardInterrupt:
            # Cleanup has to survive Ctrl-C too, or the lock file it was
            # written to release outlives the script that took it.
            self.run_cleanups()
            raise
        self.run_cleanups()
        if failure is not None:
            raise failure
        return status

    def run_cleanups(self) -> None:
        """Run every registered `ensure` block, most recent first.

        A failure in one block is reported but does not stop the others, and
        never replaces the error that ended the script. That error is what
        the reader needs to see first.
        """
        pending, self.cleanups = self.cleanups, []
        for block, home in reversed(pending):
            previous, self.current_file = self.current_file, home
            try:
                self.exec_block(block)
            except (QuitSignal, ReturnSignal, ExitRepeatSignal,
                    NextRepeatSignal):
                pass
            except FrostError as e:
                where = f" at line {e.line}" if e.line else ""
                sys.stderr.write(f"frost: cleanup failed{where}: {e.msg}\n")
                sys.stderr.flush()
            finally:
                self.current_file = previous

    def exec_block(self, stmts: list[A.Node]) -> None:
        for s in stmts:
            self.exec_statement(s)

    # -- statements

    def command_ceiling(self) -> int | None:
        """The most one command may return, or None when nothing bounds it.

        The per-command limit and what is left of the whole-run budget,
        whichever is smaller. Taking the minimum is what makes the run budget
        real: without it a script could stay under the per-command limit
        forever and move any amount in total.
        """
        limits = []
        if "command" in self.volume:
            limits.append(self.volume["command"])
        if "output" in self.volume:
            limits.append(max(0, self.volume["output"] - self.bytes_out))
        return min(limits) if limits else None

    def charge_output(self, out: str, err: str, line: int,
                      program: str | None = None) -> None:
        """Count what a command returned, and stop if it passed the budget.

        Counted whether or not a limit is set. The count is reported in the
        finish event, and the question people ask before setting a ceiling is
        what the run normally moves; answering it with a zero because nobody
        had set a ceiling yet would make the number useless exactly when it is
        wanted.
        """
        self.bytes_out += len(out.encode(errors="replace")) + \
            len(err.encode(errors="replace"))
        if not self.volume:
            return
        limit = self.volume.get("output")
        if limit is not None and self.bytes_out > limit:
            raise VolumeExceeded(
                f"the run returned {format_bytes(self.bytes_out)}, over the "
                f"{format_bytes(limit)} it is allowed", line,
                hint="raise it with --max-output, or find what is returning "
                     "more than anyone expected")

    def charge_write(self, size: int, path: str, line: int) -> None:
        """Count bytes on their way to a file, before they are written.

        Checked before the write rather than after it, because a limit that
        notices afterwards has already filled the disk it exists to protect.
        Counted either way, for the same reason as charge_output.
        """
        limit = self.volume.get("written")
        if limit is not None and self.bytes_written + size > limit:
            raise VolumeExceeded(
                f"writing {format_bytes(size)} to {path} would pass the "
                f"{format_bytes(limit)} this run may write", line,
                hint="raise it with --max-written, or write less")
        self.bytes_written += size

    def tick(self, line: int | None = None) -> None:
        """Stop if the run is out of time.

        Raised rather than killed, so `ensure` blocks still run. A deadline
        that skipped cleanup would leave exactly the mess it was meant to
        bound.
        """
        if self.deadline is None:
            return
        self._ticks += 1
        if self._ticks & 0x3F:            # every 64th statement
            return
        if time.monotonic() >= self.deadline:
            raise DeadlineExceeded(
                "the run used its whole time budget", line,
                hint="raise it with --deadline, or find what is not "
                     "finishing. A loop with no way out is reported by "
                     "--explain.")

    def exec_statement(self, node: A.Node) -> None:
        method = getattr(self, "exec_" + type(node).__name__, None)
        if method is None:
            raise FrostError(
                f"cannot execute {type(node).__name__}",
                getattr(node, "line", None))
        self.tick(getattr(node, "line", None))
        if self.trace:
            self.write_trace(node)
        return method(node)

    def write_trace(self, node: A.Node) -> None:
        """One line per statement, flushed as it goes.

        Flushed because the run worth tracing is often the one that never
        finishes, and a buffered trace of a wedged script is an empty file.
        """
        line = getattr(node, "line", None)
        text = ""
        if line and 0 < line <= len(self.source_lines):
            text = "  " + self.source_lines[line - 1].strip()
        stream = self.trace_to or sys.stderr
        stream.write(f"[frost] {line or '?':>4}{text}\n")
        stream.flush()

    def check_declared_fields(self, node: A.Put, value: Value) -> None:
        """`with fields "a", "b"` is checked the moment the value arrives.

        The alternative is discovering a missing field wherever it is first
        read, which for an optional-looking field means never: a missing key
        is empty by design, so a payload that quietly stopped carrying
        `status` would make `if the "status" of build is not "green"` take the
        failure branch forever, and nothing would say why.
        """
        if not node.fields:
            return
        if not S.is_record(value):
            raise FrostError(
                "a shape was declared, but this is not a record", node.line,
                hint='`with fields` describes a record. Parse first: '
                     'put the json of it into build with fields "status"')
        missing = [f for f in node.fields if f not in value]
        if missing:
            present = ", ".join(sorted(value)) or "nothing"
            raise FrostError(
                "the value is missing " + ", ".join(repr(m) for m in missing),
                node.line,
                hint=f"it has: {present}. A declared field has to be there, "
                     f"or every read of it downstream is silently empty.")

    def exec_Put(self, node: A.Put) -> None:
        value = self.eval(node.expr)
        target = node.target

        if target is None:
            sys.stdout.write(to_text(value) + "\n")
            sys.stdout.flush()
            return

        if isinstance(target, A.StreamTarget):
            stream = sys.stderr if target.name == "error" else sys.stdout
            stream.write(to_text(value) + "\n")
            stream.flush()
            return

        if isinstance(target, A.FileTarget):
            path = self.resolve_path(to_text(self.eval(target.path)))
            mode = "a" if node.mode == "after" else "w"
            # A deliberate release: writing a config file is a real need, and
            # --explain reports it as a secret leaving the process.
            written = to_argument(value)
            self.guard("write", path, node.line)
            self.charge_write(len(written.encode(errors="replace")) + 1, path,
                              node.line)

            def do_write() -> None:
                if node.mode == "before":
                    existing = ""
                    if os.path.exists(path):
                        with open(path) as fh:
                            existing = fh.read()
                    with open(path, "w") as fh:
                        fh.write(written + "\n" + existing)
                    return
                with open(path, mode) as fh:
                    fh.write(written + "\n")

            if self.journal is not None:
                # Replay performs nothing: that is what makes it safe to run
                # a script against a recording with no consequences.
                self.journal.write_file(node.line, path, written, do_write)
                return
            do_write()
            return

        if isinstance(target, A.FolderTarget):
            if node.mode != "into":
                raise FrostError(
                    f"the current folder can only be set with 'into', "
                    f"not {node.mode!r}", node.line)
            path = self.resolve_path(to_text(value))
            if not os.path.isdir(path):
                raise FrostError(f"there is no folder at {path!r}", node.line,
                                 hint="the folder must already exist")
            self.cwd = os.path.abspath(path)
            return

        if isinstance(target, A.FieldTarget):
            if node.mode != "into":
                raise FrostError(
                    f"a field can only be set with 'into', not {node.mode!r}",
                    node.line)
            try:
                record = self.read_target(target.source, node.line)
            except FrostError:
                record = S.new_record()      # first field creates the record
            key = to_text(self.eval(target.key))
            self.write_target(target.source,
                              S.with_field(record, key, value, node.line))
            return

        if isinstance(target, A.EnvTarget):
            name = to_text(self.eval(target.name))
            if name == "" or "=" in name or "\0" in name:
                raise FrostError(
                    f"{name!r} is not a usable environment variable name",
                    node.line)
            addition = to_argument(value)   # children need the real value
            if node.mode == "into":
                self.env[name] = addition
            else:
                current = self.env.get(name, "")
                self.env[name] = (current + addition if node.mode == "after"
                                  else addition + current)
            if self.journal is not None:
                self.journal.env_write(node.line, name, self.env[name])
            return

        if node.mode == "into":
            self.check_declared_fields(node, value)
            self.write_target(target, value)
            return

        current = self.read_target(target, node.line)
        if isinstance(current, list):
            # Appending to a list adds an element. Appending to text joins it.
            items = value if isinstance(value, list) else [value]
            self.write_target(
                target,
                current + items if node.mode == "after"
                else items + current)
            return
        addition = to_text(value)
        current = to_text(current)
        self.write_target(
            target,
            current + addition if node.mode == "after"
            else addition + current)

    def journal_run(self, journal: Journal, node: A.Run, program: str,
                    argv: list[str], stdin_text: str | None, folder: str,
                    seconds: float | None) -> None:
        """A command, recorded or replayed. Replay spawns nothing."""
        ceiling = None if node.streaming else self.command_ceiling()

        def spawn() -> tuple[str, str, int]:
            if ceiling is not None:
                out, err, code, over = run_capped(
                    argv, folder, self.env, stdin_text, seconds, ceiling)
                if over:
                    raise VolumeExceeded(
                        f"{program!r} returned more than the "
                        f"{format_bytes(ceiling)} it was allowed and was "
                        f"stopped", node.line,
                        hint="raise the limit, or ask the command for less")
                return (out, err, code)
            done = subprocess.run(argv, capture_output=not node.streaming,
                                  text=True, errors="replace", cwd=folder,
                                  env=self.env,
                                  input=stdin_text, timeout=seconds)
            return (done.stdout or "", done.stderr or "", done.returncode)

        try:
            out, err, code = journal.command(
                node.line, argv, stdin_text, folder, spawn)
        except subprocess.TimeoutExpired:
            self.it = ""
            self.result = TIMEOUT_STATUS
            self.error_output = ""
            if node.checked:
                raise FrostError(
                    f"{program!r} ran longer than {format_seconds(seconds)} "
                    f"and was stopped", node.line)
            return
        except FileNotFoundError:
            raise FrostError(f"there is no program named {program!r}",
                             node.line,
                             hint="check the name, or that it is on your PATH")
        except PermissionError:
            raise FrostError(f"{program!r} is not executable", node.line)
        except OSError as e:
            raise not_startable(program, e, node.line) from None
        except ValueError as e:
            raise FrostError(
                f"{program!r} was given an argument that cannot be passed to "
                f"a program: {e}", node.line,
                hint="a NUL byte cannot appear in an argument; pass the data "
                     "on standard input with 'reading' instead") from None

        # Charged after the fact as well as during, because a replayed run
        # spawns nothing and still has to obey the budget it is replayed
        # under.
        self.charge_output(out, err, node.line, program)

        if err:
            sys.stderr.write(self.mask_text(err))
            sys.stderr.flush()
        self.it = "" if node.streaming else self.mask(out.rstrip("\n"))
        self.result = code
        self.error_output = self.mask((err or "").rstrip("\n"))
        if node.checked and code != 0:
            raise FrostError(
                f"{program!r} failed with status {code}", node.line,
                hint=self.failure_hint(
                    "if this failure is expected, write 'try to run ...' "
                    "and check 'the result'"))

    def confine(self, argv: list[str], line: int,
                folder: str | None = None) -> list[str]:
        """The command line that runs `argv` inside the boundary, if any."""
        if self.sandbox is None:
            return argv
        from .sandbox import SandboxError
        try:
            return self.sandbox.wrap(argv, folder)
        except SandboxError as e:
            raise FrostError(e.msg, line, hint=e.hint)

    def failure_hint(self, usual: str) -> str:
        """The hint for a failed command, which the sandbox may have caused.

        A program kept from a file says so in its own words, or says nothing.
        Whoever wrote the policy needs to hear that the policy is a suspect.
        """
        if self.sandbox is None or not self.sandbox.boundary.limits_reads:
            return usual
        named = ", ".join(f'"{p}"' for p in self.sandbox.boundary.reads)
        return (f"the sandbox may be why: programs can read "
                f"{named or 'nothing'} besides the system's own files, and a "
                f"`sandbox may read` line allows more. Otherwise, {usual}")

    def remember_secret(self, name: str, plaintext: str) -> None:
        """Note a plaintext so it can be scrubbed out of what a child prints.

        Short values are skipped. A one-character secret would match
        everywhere and turn every line into markers, which is a redaction
        nobody can read and therefore one people switch off.
        """
        if plaintext and len(plaintext) >= 4:
            self.revealed[plaintext] = name

    def mask(self, text: str) -> str | Sealed:
        """Re-seal a secret a child printed back, rather than deleting it.

        The leak is ordinary: `psql` answers `authentication failed for user
        "deploy" with password hunter2` and `put it` writes that into a build
        log kept for a year. What comes back out of a program is not sealed,
        because frost did not create it.

        The first version of this replaced the plaintext with a marker, which
        closed the leak and broke the value: a token fetched from a credential
        helper would come back redacted and could never be used. Sealing is
        the mechanism that already solves that. The value keeps its plaintext
        and redacts when printed, so `put it` is safe and `run "x" with it`
        still hands over the real thing, exactly as a secret read from the
        keystore does.

        Exact match, and it says so. A program that transforms a secret before
        printing it defeats this, and `--explain` already reports the release
        point where the secret was handed over. It narrows a common leak; it
        does not detect sensitive data by shape, which is a different job and
        one that misses quietly.

        One hole worth naming rather than leaving to be found: inside a
        `pipe`, only the last stage's streams pass through frost. Earlier
        stages inherit the terminal directly, so what they print is never seen
        here and cannot be sealed.
        """
        if not text or not self.revealed:
            return text
        segments: list[Span] = [(text, None)]
        for plaintext, name in self.revealed.items():
            if not plaintext:
                continue
            out: list[Span] = []
            for chunk, origin in segments:
                if origin is not None or plaintext not in chunk:
                    out.append((chunk, origin))
                    continue
                parts = chunk.split(plaintext)
                for i, part in enumerate(parts):
                    if i:
                        out.append((plaintext, name))
                    if part:
                        out.append((part, None))
            segments = out
        if all(origin is None for _, origin in segments):
            return text
        return Sealed(segments=segments)

    def mask_text(self, text: str) -> str:
        """The same, as plain text, for a stream being written right now."""
        masked = self.mask(text)
        return to_text(masked) if isinstance(masked, Sealed) else text

    def check_hosts(self, argv: list[str], line: int) -> None:
        """Refuse a command whose actual destination the policy forbids.

        The static check reads the script; this reads the argument vector in
        the moment before `execve`, where a URL built from a file, a JSON
        field or the standard input is finally concrete. That is the only
        place a computed destination can be judged at all.

        Enforced by frost, not by the kernel. A program that ignores its
        arguments and dials out on its own is untouched by this, and the docs
        say so rather than implying a boundary that is not there.
        """
        if self.host_rules is None:
            return
        from .audit import NETWORK_PROGRAMS, Command, hosts_in, unread_destination

        forbidden, allowed = self.host_rules
        program = os.path.basename(argv[0]) if argv else ""
        hosts = hosts_in(Command(program=program, args=list(argv[1:]),
                                 line=line, checked=True, timeout=False))

        for host in hosts:
            for pattern, severity, hint in forbidden:
                if severity == "forbid" and fnmatch.fnmatchcase(host, pattern):
                    raise FrostError(
                        f"the policy does not allow reaching {host}", line,
                        hint=hint or f"it matches the rule: reaching "
                                     f"{pattern!r}")
            if allowed is not None and not any(
                    fnmatch.fnmatchcase(host, p) for p in allowed):
                raise FrostError(
                    f"the policy does not allow reaching {host}", line,
                    hint="the allow-list is: " + ", ".join(allowed))

        if allowed is not None and not hosts and program in NETWORK_PROGRAMS:
            # Fail closed, exactly as the static check does. A destination
            # nobody can read cannot be shown to be on the list, and "cannot
            # be shown" is not "is".
            raise FrostError(
                f"{program!r} runs with no destination frost can read, and "
                f"the policy allows only a named list", line,
                hint="the allow-list is: " + ", ".join(allowed) +
                     ". Put the URL in the command rather than somewhere only "
                     "the program can see.")

        if allowed is not None and unread_destination(program, argv[1:]):
            # One readable URL beside one that is not: `curl
            # https://allowed.example evil.example/x` fetches both.
            raise FrostError(
                f"{program!r} is given a destination with no scheme, whose "
                f"host frost cannot confirm, and the policy allows only a "
                f"named list", line,
                hint="write each destination as a full URL, "
                     "https://host/path")

    def guard(self, action: str, path: str, line: int) -> None:
        """Check one of frost's own file operations against the boundary.

        Enforced here rather than by the kernel, because this never becomes a
        child process. A weaker guarantee than the one covering commands, and
        named differently in the documentation for that reason.
        """
        if self.sandbox is None:
            return
        from .sandbox import SandboxError
        try:
            getattr(self.sandbox, "check_" + action)(path, line)
        except SandboxError as e:
            raise FrostError(e.msg, line, hint=e.hint)

    def eval_timeout(self, node: A.Run | A.Pipe) -> float | None:
        if node.timeout is None:
            return None
        seconds = to_number(self.eval(node.timeout), node.line)
        if seconds <= 0:
            raise FrostError("a timeout must be greater than zero", node.line)
        return seconds

    def child_folder(self, node: A.Run | A.Pipe) -> str:
        """Where a child process should run: its own folder, or the script's."""
        if node.folder is None:
            return self.cwd
        path = self.resolve_path(to_text(self.eval(node.folder)))
        if not os.path.isdir(path):
            raise FrostError(f"there is no folder at {path!r}", node.line,
                             hint="the folder must exist before a command "
                                  "can run in it")
        return path

    def exec_Run(self, node: A.Run) -> None:
        program = to_text(self.eval(node.program))
        args: list[str] = []
        for a in node.args:
            v = self.eval(a)
            if isinstance(v, list):
                args.extend(to_argument(x) for x in v)
            else:
                args.append(to_argument(v))

        seconds = self.eval_timeout(node)
        stdin_text = None
        if node.stdin is not None:
            stdin_text = to_argument(self.eval(node.stdin))
            if not stdin_text.endswith("\n"):
                stdin_text += "\n"

        argv = [program] + args
        self.check_hosts(argv, node.line)
        folder = self.child_folder(node)
        argv = self.confine(argv, node.line, folder)

        if self.journal is not None:
            return self.journal_run(self.journal, node, program, argv,
                                    stdin_text, folder, seconds)

        ceiling = None if node.streaming else self.command_ceiling()

        try:
            # `showing output` lets the child write straight to the terminal:
            # the only way to see a long build as it happens, or to run
            # anything interactive at all. Nothing is captured, so `it` is
            # empty afterwards rather than stale. Nothing is counted either,
            # which is a hole a limit cannot close: the bytes never pass
            # through frost.
            if ceiling is not None:
                out, err, code, over = run_capped(
                    argv, folder, self.env, stdin_text, seconds, ceiling)
                if over:
                    raise VolumeExceeded(
                        f"{program!r} returned more than the "
                        f"{format_bytes(ceiling)} it was allowed and was "
                        f"stopped", node.line,
                        hint="raise the limit, or ask the command for less")
                proc = subprocess.CompletedProcess(argv, code, out, err)
            else:
                # Undecodable output is replaced rather than refused, as
                # run_capped already does: whether a script can read a
                # command's answer should not depend on whether a volume
                # limit happens to be set.
                proc = subprocess.run(argv,
                                      capture_output=not node.streaming,
                                      text=True, errors="replace",
                                      cwd=folder,
                                      env=self.env, input=stdin_text,
                                      timeout=seconds)
        except subprocess.TimeoutExpired as e:
            partial = e.stdout or ""
            if isinstance(partial, bytes):
                partial = partial.decode(errors="replace")
            self.it = partial.rstrip("\n")
            self.result = TIMEOUT_STATUS
            self.error_output = ""
            if node.checked:
                raise FrostError(
                    f"{program!r} ran longer than "
                    f"{format_seconds(seconds)} and was stopped",
                    node.line,
                    hint="if a slow run is acceptable, write 'try to run ...' "
                         "and check 'the result' for 124")
            return
        except FileNotFoundError:
            raise FrostError(f"there is no program named {program!r}",
                             node.line,
                             hint="check the name, or that it is on your PATH")
        except PermissionError:
            raise FrostError(f"{program!r} is not executable", node.line)
        except OSError as e:
            raise not_startable(program, e, node.line) from None
        except ValueError as e:
            # An argument holding a NUL cannot be passed to execve, and the
            # standard library reports it by raising out of the fork. That
            # reached the terminal as a Python traceback, which tells the
            # person reading it nothing about their script and everything
            # about ours.
            raise FrostError(
                f"{program!r} was given an argument that cannot be passed to "
                f"a program: {e}", node.line,
                hint="a NUL byte cannot appear in an argument; pass the data "
                     "on standard input with 'reading' instead") from None

        self.charge_output(proc.stdout or "", proc.stderr or "", node.line,
                           program)

        if proc.stderr:
            sys.stderr.write(self.mask_text(proc.stderr))
            sys.stderr.flush()

        self.it = ("" if node.streaming
                   else self.mask(proc.stdout.rstrip("\n")))
        self.result = proc.returncode
        self.error_output = self.mask((proc.stderr or "").rstrip("\n"))

        if node.checked and proc.returncode != 0:
            raise FrostError(
                f"{program!r} failed with status {proc.returncode}",
                node.line,
                hint=self.failure_hint(
                    "if this failure is expected, write 'try to run ...' "
                    "and check 'the result'"))

    def exec_Pipe(self, node: A.Pipe) -> None:
        # Resolved before the stages, because confining one needs to know
        # where it will run.
        folder = self.child_folder(node)
        commands = []
        for stage in node.stages:
            program = to_text(self.eval(stage.program))
            args: list[str] = []
            for a in stage.args:
                v = self.eval(a)
                if isinstance(v, list):
                    args.extend(to_argument(x) for x in v)
                else:
                    args.append(to_argument(v))
            argv = [program] + args
            self.check_hosts(argv, stage.line)
            argv = self.confine(argv, stage.line, folder)
            commands.append((argv, stage.line))

        seconds = self.eval_timeout(node)

        # `pipe reading X` feeds the first stage. The text goes through a
        # temporary file rather than a pipe we write to ourselves: writing
        # into stage one while waiting on the last stage's output is the
        # classic way to deadlock a pipeline on a large input.
        feed = None
        if node.stdin is not None:
            # to_argument, as `run ... reading` does: a program reading its
            # input genuinely needs the plaintext, and to_text would have fed
            # it the redaction marker instead.
            text = to_argument(self.eval(node.stdin))
            if not text.endswith("\n"):
                text += "\n"
            feed = tempfile.TemporaryFile(mode="w+")  # noqa: SIM115
            feed.write(text)
            feed.seek(0)

        procs = []
        prev_stdout: IO[str] | None = feed
        try:
            for idx, (cmd, line) in enumerate(commands):
                last = idx == len(commands) - 1
                try:
                    p = subprocess.Popen(
                        cmd,
                        stdin=prev_stdout,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE if last else None,
                        text=True,
                        errors="replace",
                        cwd=folder,
                        env=self.env,
                    )
                except FileNotFoundError:
                    raise FrostError(
                        f"there is no program named {cmd[0]!r}", line)
                except PermissionError:
                    raise FrostError(f"{cmd[0]!r} is not executable", line)
                except OSError as e:
                    raise not_startable(cmd[0], e, line) from None
                except ValueError as e:
                    raise FrostError(
                        f"{cmd[0]!r} was given an argument that cannot be "
                        f"passed to a program: {e}", line,
                        hint="a NUL byte cannot appear in an argument; pass "
                             "the data on standard input with 'reading' "
                             "instead") from None
                if prev_stdout is not None:
                    prev_stdout.close()
                prev_stdout = p.stdout
                procs.append((p, cmd[0], line))
        except FrostError:
            for p, _, _ in procs:
                p.kill()
            if feed is not None and not feed.closed:
                feed.close()
            raise

        final = procs[-1][0]
        try:
            out, err = final.communicate(timeout=seconds)
        except subprocess.TimeoutExpired:
            for p, _, _ in procs:
                p.kill()
            for p, _, _ in procs:
                p.wait()
            self.it = ""
            self.result = TIMEOUT_STATUS
            self.error_output = ""
            if node.checked:
                raise FrostError(
                    f"the pipe ran longer than {format_seconds(seconds)} "
                    "and was stopped", node.line,
                    hint="if a slow pipe is acceptable, write 'try to pipe' "
                         "and check 'the result' for 124")
            return
        for p, _, _ in procs[:-1]:
            p.wait()

        if err:
            sys.stderr.write(self.mask_text(err))
            sys.stderr.flush()

        self.it = self.mask((out or "").rstrip("\n"))
        self.error_output = self.mask((err or "").rstrip("\n"))

        # pipefail by default: the first failing stage wins.
        failed = None
        for p, name, line in procs:
            if p.returncode != 0:
                failed = (name, p.returncode, line)
                break
        self.result = failed[1] if failed else 0

        if node.checked and failed:
            name, code, line = failed
            raise FrostError(
                f"stage {name!r} of the pipe failed with status {code}",
                line,
                hint=self.failure_hint(
                    "if this failure is expected, write 'try to pipe'"))

    def exec_If(self, node: A.If) -> None:
        if truthy(self.eval(node.cond)):
            self.exec_block(node.then_block)
        elif node.else_block is not None:
            self.exec_block(node.else_block)

    def exec_RepeatTimes(self, node: A.RepeatTimes) -> None:
        count = int(to_number(self.eval(node.count), node.line))
        for _ in range(count):
            try:
                self.exec_block(node.block)
            except NextRepeatSignal:
                continue
            except ExitRepeatSignal:
                break

    def exec_RepeatWith(self, node: A.RepeatWith) -> None:
        start = to_number(self.eval(node.start), node.line)
        stop = to_number(self.eval(node.stop), node.line)
        step = to_number(self.eval(node.step), node.line) if node.step else None
        if step is None:
            step = 1 if stop >= start else -1
        if step == 0:
            raise FrostError("a repeat step of 0 would never finish", node.line)
        current = start
        while (current <= stop) if step > 0 else (current >= stop):
            self.set_var(node.var, current)
            try:
                self.exec_block(node.block)
            except NextRepeatSignal:
                pass
            except ExitRepeatSignal:
                break
            current += step

    def exec_RepeatForEach(self, node: A.RepeatForEach) -> None:
        # `repeat for each line in the standard input` is the shape of every
        # filter, and reading the whole stream first makes frost useless for
        # one that never ends: a tail, a log follow, anything piped from a
        # long-running command. Lines are consumed as they arrive.
        if (node.kind == "line" and isinstance(node.source, A.StdInRef)
                and self._stdin_text is None):
            return self.stream_standard_input(node)

        parts = as_chunks(self.eval(node.source), node.kind)
        for part in parts:
            self.set_var(node.var, part)
            try:
                self.exec_block(node.block)
            except NextRepeatSignal:
                continue
            except ExitRepeatSignal:
                break

    def stream_standard_input(self, node: A.RepeatForEach) -> None:
        """Run the loop body per line, as the lines arrive.

        Under a recording the text is still consumed lazily, but the whole of
        what was read is written down at the end, so a replay of a streaming
        filter is deterministic.
        """
        if self.journal is not None and self.journal.replaying:
            recorded = self.journal.standard_input(lambda: "")
            lines = recorded.split("\n") if recorded else []
            self._stdin_text = ""
            self.walk_lines(node, lines)
            return

        consumed: list[str] = []

        def source() -> Iterator[str]:
            stream = sys.stdin
            if stream is None:
                return
            for line in stream:
                text = line.rstrip("\n")
                consumed.append(text)
                yield text

        try:
            exhausted = self.walk_lines(node, source())
        finally:
            if self.journal is not None:
                self.journal.standard_input(lambda: "\n".join(consumed))
        # Everything was consumed, so a later read finds nothing. An early
        # `exit repeat` leaves the rest in the pipe for whoever asks next.
        if exhausted:
            self._stdin_text = ""

    def walk_lines(self, node: A.RepeatForEach,
                   lines: Iterable[str]) -> bool:
        """The loop body over an iterator of lines. True if it ran to the end."""
        for line in lines:
            self.set_var(node.var, line)
            try:
                self.exec_block(node.block)
            except NextRepeatSignal:
                continue
            except ExitRepeatSignal:
                return False
        return True

    def exec_RepeatWhile(self, node: A.RepeatWhile) -> None:
        guard = 0
        while True:
            cond = truthy(self.eval(node.cond))
            if node.until:
                cond = not cond
            if not cond:
                break
            try:
                self.exec_block(node.block)
            except NextRepeatSignal:
                pass
            except ExitRepeatSignal:
                break
            guard += 1
            if guard > 10_000_000:
                raise FrostError("loop ran away", node.line)

    def exec_RepeatForever(self, node: A.RepeatForever) -> None:
        while True:
            try:
                self.exec_block(node.block)
            except NextRepeatSignal:
                continue
            except ExitRepeatSignal:
                break

    def exec_ExitRepeat(self, node: A.ExitRepeat) -> NoReturn:
        raise ExitRepeatSignal()

    def exec_NextRepeat(self, node: A.NextRepeat) -> NoReturn:
        raise NextRepeatSignal()

    def exec_Quit(self, node: A.Quit) -> None:
        status = 0
        if node.status is not None:
            status = int(to_number(self.eval(node.status), node.line))
        raise QuitSignal(status)

    def exec_HandlerDef(self, node: A.HandlerDef) -> None:
        self.handlers[node.name] = node
        # A handler defined inside a block exists once the block has run, as
        # it does in a single file. The per-file tables only list top-level
        # definitions, so without this a script lost its nested handlers the
        # moment it gained a `use`.
        if self.current_file is not None:
            self.handler_tables.setdefault(
                self.current_file, {})[node.name] = node
            self.handler_home.setdefault(id(node), self.current_file)

    def exec_Return(self, node: A.Return) -> NoReturn:
        raise ReturnSignal(self.eval(node.expr) if node.expr else "")

    def exec_Ensure(self, node: A.Ensure) -> None:
        # The cleanup runs later, by which point the current file may be a
        # different one, so it remembers where it came from.
        self.cleanups.append((node.block, self.current_file))

    def exec_Use(self, node: A.Use) -> None:
        """Imports are resolved before anything runs; nothing happens here."""

    def exec_Arith(self, node: A.Arith) -> None:
        amount = to_number(self.eval(node.amount), node.line)
        current = to_number(self.read_target(node.target, node.line),
                            node.line)
        if node.op == "add":
            current += amount
        elif node.op == "subtract":
            current -= amount
        elif node.op == "multiply":
            current *= amount
        else:
            if amount == 0:
                raise FrostError("cannot divide by zero", node.line)
            current /= amount
        self.write_target(node.target, current)

    def exec_DeleteFile(self, node: A.DeleteFile) -> None:
        path = self.resolve_path(to_text(self.eval(node.path)))
        self.guard("delete", path, node.line)

        def remove() -> None:
            try:
                os.remove(path)
            except FileNotFoundError:
                raise FrostError(f"there is no file at {path!r}", node.line)

        if self.journal is not None:
            return self.journal.delete_file(node.line, path, remove)
        return remove()

    def visible_handlers(self) -> dict[str, A.HandlerDef]:
        """The names the code currently running is allowed to call."""
        if self.current_file is not None:
            return self.handler_tables.get(self.current_file, self.handlers)
        return self.handlers

    def call_handler(self, name: str, args: list[Value],
                     line: int) -> Value:
        """Run a handler and return what it returned.

        Shared by the statement form, which lands the value in `it`, and the
        expression form, which does not, an expression buried inside another
        expression must not quietly replace the last command's output.
        """
        handler = self.visible_handlers().get(name)
        if handler is None:
            raise FrostError(
                f"there is no handler named {name!r}", line,
                hint="define it with:  to " + name + " ... end " + name)
        if len(args) != len(handler.params):
            raise FrostError(
                f"{name!r} expects {len(handler.params)} value(s) "
                f"but got {len(args)}", line)
        self.scopes.append(dict(zip(handler.params, args, strict=True)))
        # While the handler runs, names resolve in the file that defined it.
        home = self.handler_home.get(id(handler), self.current_file)
        previous, self.current_file = self.current_file, home
        try:
            self.exec_block(handler.block)
            return ""
        except ReturnSignal as r:
            return r.value
        finally:
            self.scopes.pop()
            self.current_file = previous

    def exec_Call(self, node: A.Call) -> None:
        self.it = self.call_handler(
            node.name, [self.eval(a) for a in node.args], node.line)

    # -- expressions

    def eval(self, node: A.Node) -> Value:
        method = getattr(self, "eval_" + type(node).__name__, None)
        if method is None:
            raise FrostError(f"cannot evaluate {type(node).__name__}",
                             getattr(node, "line", None))
        return method(node)

    def eval_Lit(self, node: A.Lit) -> str | float | bool:
        return node.value

    def eval_Var(self, node: A.Var) -> Value:
        return self.get_var(node.name, node.line)

    def eval_ItRef(self, node: A.ItRef) -> Value:
        return self.it

    def eval_ResultRef(self, node: A.ResultRef) -> int:
        return self.result

    def eval_ArgList(self, node: A.ArgList) -> list[str]:
        return list(self.argv)

    def exec_Wait(self, node: A.Wait) -> None:
        """Sleep, unless this is a replay, then the wait is already known to
        have happened and re-serving it would only make the replay slow."""
        seconds = to_number(self.eval(node.seconds), node.line)
        if seconds < 0:
            raise FrostError("a wait cannot be negative", node.line)
        if self.journal is None:
            time.sleep(seconds)
            return
        self.journal.wait(node.line, seconds, time.sleep)

    def eval_FolderExists(self, node: A.FolderExists) -> bool:
        path = self.resolve_path(to_text(self.eval(node.path)))
        self.guard("read", path, node.line)
        return os.path.isdir(path)

    def eval_Padded(self, node: A.Padded) -> str:
        text = to_text(self.eval(node.value))
        width = int(to_number(self.eval(node.width), node.line))
        if width < 0:
            raise FrostError("a width cannot be negative", node.line)
        return text.rjust(width) if node.side == "left" else text.ljust(width)

    def eval_DurationOf(self, node: A.DurationOf) -> str:
        return human_duration(to_number(self.eval(node.seconds), node.line))

    def eval_EachRef(self, node: A.EachRef) -> Value:
        if not self._each:
            raise FrostError(
                "'each' has no value here", node.line,
                hint="it names the item being weighed, so it only means "
                     "something inside a sort key: the sorted lines by the "
                     "second word of each")
        return self._each[-1]

    def eval_SortedBy(self, node: A.SortedBy) -> list[Value]:
        """Sort by a computed key rather than by the whole value.

        The key is evaluated once per item with `each` bound to it, and the
        same numeric-or-alphabetic rule applies as everywhere else, so sorting
        by a column of numbers does not put 10 before 9.
        """
        items = as_list(self.eval(node.source))
        keys = []
        for item in items:
            self._each.append(item)
            try:
                keys.append(to_text(self.eval(node.key)))
            finally:
                self._each.pop()
        order = sort_key(keys)
        return [item for _, item in
                sorted(zip(keys, items, strict=True), key=lambda pair: order(pair[0]))]

    def eval_RunIdRef(self, node: A.RunIdRef) -> str:
        """Recorded, so a replay reports the run it is replaying.

        Serving a fresh id would make every replay of a script that stamps one
        differ from the recording, which is the same reason the clock is
        written down rather than re-read.
        """
        if self.journal is None:
            return self.run_id
        return self.journal.run_id(node.line, self.run_id)

    def eval_ErrorRef(self, node: A.ErrorRef) -> Value:
        return self.error_output

    def eval_EmptyRecord(self, node: A.EmptyRecord) -> S.Record:
        return S.new_record()

    def eval_FieldRef(self, node: A.FieldRef) -> Value:
        return S.field(self.eval(node.source), self.eval(node.key), node.line)

    def eval_KeysOf(self, node: A.KeysOf) -> list[str]:
        return S.keys_of(self.eval(node.expr), node.line)

    def eval_ValuesOf(self, node: A.ValuesOf) -> list[Value]:
        return S.values_of(self.eval(node.expr), node.line)

    def eval_JsonOf(self, node: A.JsonOf) -> Value:
        try:
            return S.from_json(self.eval(node.expr))
        except S.JsonError as e:
            raise FrostError(
                e.msg, node.line,
                hint="a command that failed often writes an error message "
                     "where JSON was expected: check 'the result' first, and "
                     "'the error output' to see what it said")

    def eval_JsonTextOf(self, node: A.JsonTextOf) -> str | Sealed:
        return S.to_json(self.eval(node.expr))

    def eval_ClockRef(self, node: A.ClockRef) -> str | float:
        """A clock reading, written down so a replay stays deterministic.

        A recording whose timestamps move every time it is replayed is not a
        fixture, it is a diff generator, the same reason command output is
        recorded rather than re-fetched.
        """
        if self.journal is None:
            return _read_clock(node.which)
        return self.journal.clock(node.line, node.which, _read_clock)

    def eval_CurrentFolder(self, node: A.CurrentFolder) -> str:
        return self.cwd

    def eval_EnvRef(self, node: A.EnvRef) -> str:
        name = to_text(self.eval(node.name))
        value = self.env.get(name, "")
        if self.journal is not None:
            return self.journal.env_read(node.line, name, value)
        return value

    def eval_SecretEnvRef(self, node: A.SecretEnvRef) -> Sealed:
        name = to_text(self.eval(node.name))
        plaintext = self.env.get(name, "")
        self.remember_secret(name, plaintext)
        if self.journal is not None:
            self.journal.note_secret(name, plaintext)
        return Sealed(plaintext, name)

    def eval_SecretFileRef(self, node: A.SecretFileRef) -> Sealed:
        path = to_text(self.eval(node.path))
        resolved = self.resolve_path(path)
        try:
            with open(resolved) as fh:
                plaintext = fh.read().rstrip("\n")
            self.remember_secret(path, plaintext)
            if self.journal is not None:
                self.journal.note_secret(path, plaintext)
            return Sealed(plaintext, path)
        except FileNotFoundError:
            raise FrostError(f"there is no file at {resolved!r}", node.line)
        except IsADirectoryError:
            raise FrostError(f"{resolved!r} is a folder, not a file", node.line)

    def eval_SecretRef(self, node: A.SecretRef) -> Sealed:
        name = to_text(self.eval(node.name))
        if self.keystore is None:
            raise FrostError(
                f"no keystore is open, so the secret {name!r} cannot be read",
                node.line,
                hint="run with:  frost --keystore <file> --role <role> "
                     "script.frost")
        try:
            plaintext = self.keystore.open_secret(name, self.role)
            self.remember_secret(name, plaintext)
            if self.journal is not None:
                self.journal.note_secret(name, plaintext)
            return Sealed(plaintext, name)
        except KeyError:
            raise FrostError(
                f"the keystore has no secret named {name!r}", node.line,
                hint="list what it holds with:  frost keystore list <file>")
        except PermissionError as e:
            raise FrostError(str(e), node.line)

    def eval_GlobalRef(self, node: A.GlobalRef) -> Value:
        if node.name not in self.globals:
            raise FrostError(
                f"there is no global named {node.name!r}", node.line,
                hint="assign it first with:  put ... into the global "
                     + node.name)
        return self.globals[node.name]

    def eval_FileRef(self, node: A.FileRef) -> str:
        path = self.resolve_path(to_text(self.eval(node.path)))
        self.guard("read", path, node.line)

        def read() -> str:
            try:
                with open(path) as fh:
                    return fh.read().rstrip("\n")
            except FileNotFoundError:
                raise FrostError(f"there is no file at {path!r}", node.line)
            except IsADirectoryError:
                raise FrostError(f"{path!r} is a folder, not a file",
                                 node.line)

        if self.journal is not None:
            return self.journal.read_file(node.line, path, read)
        return read()

    def eval_FileExists(self, node: A.FileExists) -> bool:
        inner = node.path
        if isinstance(inner, A.FileRef):
            path = to_text(self.eval(inner.path))
        else:
            path = to_text(self.eval(inner))
        resolved = self.resolve_path(path)
        if self.journal is not None:
            return self.journal.file_exists(
                node.line, resolved, lambda: os.path.exists(resolved))
        return os.path.exists(resolved)

    def eval_UnaryOp(self, node: A.UnaryOp) -> float | bool:
        if node.op == "not":
            return not truthy(self.eval(node.operand))
        return -to_number(self.eval(node.operand), node.line)

    def eval_Logical(self, node: A.Logical) -> bool:
        left = truthy(self.eval(node.left))
        if node.op == "and":
            return left and truthy(self.eval(node.right))
        return left or truthy(self.eval(node.right))

    def eval_BinOp(self, node: A.BinOp) -> Value:
        left = self.eval(node.left)
        right = self.eval(node.right)
        if node.op in ("&", "&&"):
            separator = " " if node.op == "&&" else ""
            # A connection string built from a password is a password. Without
            # this, one concatenation would launder a secret into plain text
            # and the redaction would be worth nothing.
            if is_sealed(left):
                return left.joined(right, separator)
            if is_sealed(right):
                return right.preceded_by(left, separator)
            return to_text(left) + separator + to_text(right)
        a = to_number(left, node.line)
        b = to_number(right, node.line)
        try:
            if node.op == "+":
                return finite(a + b, node.line)
            if node.op == "-":
                return finite(a - b, node.line)
            if node.op == "*":
                return finite(a * b, node.line)
            if node.op == "^":
                if a == 0 and b < 0:
                    raise FrostError("cannot divide by zero", node.line)
                # Decided before computing: an int raised to an int is exact
                # in Python, so 2 ^ 100000000 would spend minutes building a
                # number finite() then refuses. Past 2 ^ 1100 no base of 2 or
                # more fits in a float.
                if abs(a) >= 2 and b > 1100:
                    raise OverflowError
                return finite(a ** b, node.line)
        except OverflowError:
            raise FrostError("that number is too large to work with",
                             node.line) from None
        if node.op == "/":
            if b == 0:
                raise FrostError("cannot divide by zero", node.line)
            return finite(a / b, node.line)
        raise FrostError(f"unknown operator {node.op!r}", node.line)

    def eval_Compare(self, node: A.Compare) -> bool:
        left = self.eval(node.left)

        # Comparisons see through the seal. A comparison yields one bit, and
        # checking that a credential is not the placeholder from the example
        # config is exactly the kind of check a careful script does. Comparing
        # the markers instead would silently answer the wrong question, every
        # secret would look equal to every other.
        def text(value: Value) -> str:
            return to_text(reveal(value))

        if node.op == "is empty":
            return text(left).strip() == ""
        if node.right is None:             # `is not empty`
            return text(left).strip() != ""

        right = self.eval(node.right)

        if node.op == "contains":
            if isinstance(left, list):
                return text(right) in [text(x) for x in left]
            return text(right) in text(left)
        if node.op == "in":
            if isinstance(right, list):
                return text(left) in [text(x) for x in right]
            return text(left) in text(right)
        if node.op == "starts with":
            return text(left).startswith(text(right))
        if node.op == "ends with":
            return text(left).endswith(text(right))

        if is_sealed(left) or is_sealed(right):
            # Constant time, so a comparison cannot be turned into an oracle
            # that recovers the value one character at a time.
            if node.op in ("=", "is"):
                return hmac.compare_digest(text(left), text(right))
            if node.op == "is not":
                return not hmac.compare_digest(text(left), text(right))

        a: Any
        b: Any
        if is_numberish(left) and is_numberish(right):
            a, b = to_number(left), to_number(right)
        else:
            a, b = text(left), text(right)

        if node.op in ("=", "is"):
            return a == b
        if node.op == "is not":
            return a != b
        if node.op == ">":
            return a > b
        if node.op == "<":
            return a < b
        if node.op == ">=":
            return a >= b
        if node.op == "<=":
            return a <= b
        raise FrostError(f"unknown comparison {node.op!r}", node.line)

    def eval_Matches(self, node: A.Matches) -> bool:
        subject = to_text(self.eval(node.subject))
        pattern = to_text(self.eval(node.pattern))
        rx = self.compile_pattern(pattern, node.line)
        return self.record_match(rx.search(subject))

    def eval_IsLike(self, node: A.IsLike) -> bool:
        subject = to_text(self.eval(node.subject))
        pattern = to_text(self.eval(node.pattern))
        return fnmatch.fnmatchcase(subject, pattern)

    def eval_MatchGroups(self, node: A.MatchGroups) -> list[str]:
        return list(self.match_groups)

    def eval_WholeMatch(self, node: A.WholeMatch) -> str:
        return self.whole_match

    def eval_EveryMatch(self, node: A.EveryMatch) -> list[str]:
        pattern = to_text(self.eval(node.pattern))
        source = to_text(self.eval(node.source))
        rx = self.compile_pattern(pattern, node.line)
        return [m.group(0) for m in rx.finditer(source)]

    def exec_Replace(self, node: A.Replace) -> None:
        pattern = to_text(self.eval(node.pattern))
        replacement = to_text(self.eval(node.replacement))
        current = to_text(self.read_target(node.target, node.line))
        rx = self.compile_pattern(pattern, node.line)
        try:
            self.write_target(node.target, rx.sub(replacement, current))
        except re.error as e:
            raise FrostError(f"that replacement is not valid: {e}", node.line)

    # Measurements see through the seal, for the same reason comparisons do:
    # the marker's length is not the answer to any question anyone asked, and
    # returning it would be silently wrong rather than safely refusing. A
    # length is a far smaller leak than a wrong answer.

    def eval_LengthOf(self, node: A.LengthOf) -> int:
        v = reveal(self.eval(node.source))
        if isinstance(v, list):
            return len(v)
        return len(to_text(v))

    def eval_CountOf(self, node: A.CountOf) -> int:
        return len(as_chunks(reveal(self.eval(node.source)), node.kind))

    def eval_StdInRef(self, node: A.StdInRef) -> str:
        if self._stdin_text is None:
            def read() -> str:
                try:
                    return ("" if sys.stdin is None
                            else sys.stdin.read()).rstrip("\n")
                except (OSError, ValueError):
                    return ""
            self._stdin_text = (self.journal.standard_input(read)
                                if self.journal is not None else read())
        return self._stdin_text

    def eval_EmptyList(self, node: A.EmptyList) -> list[Value]:
        return []

    def eval_SplitBy(self, node: A.SplitBy) -> list[Value]:
        separator = to_text(self.eval(node.separator))
        if separator == "":
            raise FrostError("cannot split on an empty separator", node.line,
                             hint='to split into characters, write: '
                                  'the characters of X')
        source = self.eval(node.source)
        parts = to_text(reveal(source)).split(separator)
        return [seal_like(source, p) for p in parts]

    def eval_JoinedBy(self, node: A.JoinedBy) -> Value:
        separator = to_text(self.eval(node.separator))
        source = self.eval(node.source)
        items = as_list(reveal(source))
        sealed = first_sealed([source] + list(items))
        joined = separator.join(to_text(reveal(p)) for p in items)
        return seal_like(sealed, joined) if sealed is not None else joined

    def eval_ChunkList(self, node: A.ChunkList) -> list[Value]:
        source = self.eval(node.source)
        parts = as_chunks(reveal(source), node.kind)
        return [seal_like(source, p) for p in parts]

    def eval_Transform(self, node: A.Transform) -> Value:
        source = self.eval(node.source)
        value = reveal(source)          # transformed text keeps the seal
        op = node.op
        if op == "uppercase":
            return seal_like(source, to_text(value).upper())
        if op == "lowercase":
            return seal_like(source, to_text(value).lower())
        if op == "trimmed":
            return seal_like(source, to_text(value).strip())
        if op == "rounded":
            return round(to_number(value, node.line))
        if op == "absolute":
            return abs(to_number(value, node.line))

        items = as_list(value)
        if op == "sorted":
            try:
                return sorted(items, key=sort_key(items))
            except (TypeError, FrostError):
                return sorted(to_text(i) for i in items)
        if op == "reversed":
            return list(reversed(items))
        if op == "unique":
            seen, out = set(), []
            for item in items:
                text = to_text(item)
                if text not in seen:
                    seen.add(text)
                    out.append(item)
            return out
        raise FrostError(f"unknown transformation {op!r}", node.line)

    def eval_Aggregate(self, node: A.Aggregate) -> float:
        items = as_list(self.eval(node.source))
        if not items:
            raise FrostError(
                f"the {node.op} of nothing is undefined", node.line,
                hint="check the list is not empty before asking for its "
                     + node.op)
        numbers = [to_number(i, node.line) for i in items]
        if node.op == "sum":
            return sum(numbers)
        if node.op == "largest":
            return max(numbers)
        if node.op == "smallest":
            return min(numbers)
        if node.op == "average":
            return sum(numbers) / len(numbers)
        raise FrostError(f"unknown aggregate {node.op!r}", node.line)

    def eval_FuncCall(self, node: A.FuncCall) -> Value:
        if not node.args and node.name not in self.visible_handlers():
            # `the frobnitz` with no handler of that name was never a call;
            # it was a mistyped property. Say so, as the parser would.
            raise FrostError(
                f"'the' must be followed by a property or chunk, found "
                f"{node.name!r}", node.line,
                hint="try: the result / the first line of X / "
                     "the number of words in X / the length of X")
        return self.call_handler(node.name, [self.eval(a) for a in node.args],
                                 node.line)

    def eval_Chunk(self, node: A.Chunk) -> Value:
        source = self.eval(node.source)
        # A word of a password is still part of a password.
        return seal_like(source, self.chunk_of(node, reveal(source)))

    def chunk_of(self, node: A.Chunk, source: Value) -> Value:
        parts = as_chunks(source, node.kind)
        n = len(parts)

        if isinstance(node.start, str):
            if n == 0:
                return ""
            if node.start == "last":
                return parts[-1]
            if node.start == "middle":
                return parts[(n - 1) // 2]
            return random.choice(parts)         # `any`

        start = int(to_number(self.eval(node.start), node.line))
        if start < 0:
            start = n + start + 1

        if node.end is None:
            if start < 1 or start > n:
                return ""
            return parts[start - 1]

        end = int(to_number(self.eval(node.end), node.line))
        if end < 0:
            end = n + end + 1
        lo = max(1, start)
        hi = min(n, end)
        if lo > hi:
            return ""
        return join_chunks(parts[lo - 1:hi], node.kind)

    # -- helpers

    def resolve_path(self, path: str) -> str:
        expanded = os.path.expanduser(path)
        if os.path.isabs(expanded):
            return expanded
        return os.path.join(self.cwd, expanded)
