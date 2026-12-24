"""Recording a run, and replaying it without touching anything.

A frost script's capabilities are knowable before it runs. What it actually
*did* was not knowable at all, you ran it and watched. That gap is what this
closes:

    frost --record run.json deploy.frost      # run it, write down everything
    frost --replay run.json deploy.frost      # run it again, spawn nothing

A recording holds every input the run consumed and every effect it produced:
each command with its arguments, standard input, output and exit status; each
file read and its contents; each environment variable read; whatever was piped
in. Replay serves those recorded answers back and performs no effects at all,
no process is spawned, no file is written, nothing is deleted.

Two things fall out.

**Snapshot testing for shell scripts.** A recording is a fixture. Change the
script, replay it, and every command it would run is compared against what it
ran before. A refactor that was meant to be behaviour-preserving either is or
is not, and you find out without a database or a network.

**Divergence is a finding, not a crash.** If the script asks for something the
recording does not have, that is reported as a difference, the recorded run
did X here, this one wants Y, because that is the useful output. A stack
trace would only tell you it happened.

## Secrets

Values are never recorded. A secret read is written down as its *name*, and
the plaintext is replaced on replay by a marker that carries the same seal, so
the redaction rules still hold. Any plaintext the run revealed is also scrubbed
from recorded command output, since a program handed a credential may well
echo it back.

That makes a recording safe to commit, which is the point, a fixture you
cannot check in is not a fixture. The scrubbing is exact-match and says so: a
program that transforms a secret before printing it will defeat it, and the
manifest already reports that the secret was released there.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from typing import Any, Protocol, TypeAlias

SCHEMA_VERSION = 1


class Divergence(Exception):
    """The script asked for something the recording does not have."""

    def __init__(self, msg: str, line: int | None = None,
                 expected: str | None = None,
                 actual: str | None = None) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line
        self.expected = expected
        self.actual = actual


def _scrub(text: str | None, secrets: dict[str, str]) -> str | None:
    """Remove any revealed plaintext from text about to be written down."""
    if not text or not secrets:
        return text
    for value, name in secrets.items():
        if value and value in text:
            text = text.replace(value, f"«secret {name}»")
    return text


def _scrub_event(event: Any, secrets: dict[str, str]) -> Any:
    """Scrub every string anywhere in an event.

    Field by field is how a leak gets in: the first version of this scrubbed
    output and forgot the argument list, so `run "psql" with password` wrote
    the credential straight into the recording. Walking the whole structure
    means a field added later is covered without anyone remembering to.
    """
    if not secrets:
        return event
    if isinstance(event, str):
        return _scrub(event, secrets)
    if isinstance(event, dict):
        return {k: _scrub_event(v, secrets) for k, v in event.items()}
    if isinstance(event, list):
        return [_scrub_event(v, secrets) for v in event]
    return event


Event: TypeAlias = dict[str, Any]
# What a command did: standard output, standard error, exit status.
Effect: TypeAlias = tuple[str, str, int]


class Journal(Protocol):
    """Every way a script touches the world, as one interface.

    The interpreter calls this instead of performing effects itself, which is
    what lets a recording be made, a replay be served, and telemetry be
    emitted without the interpreter knowing which is happening. Each method
    is handed the function that would do the real thing and decides whether
    to call it.
    """

    @property
    def replaying(self) -> bool: ...

    def note_secret(self, name: str, plaintext: str) -> None: ...

    def command(self, line: int, argv: list[str], stdin: str | None,
                folder: str | None, run: Callable[[], Effect]) -> Effect: ...

    def read_file(self, line: int, path: str,
                  read: Callable[[], str]) -> str: ...

    def file_exists(self, line: int, path: str,
                    check: Callable[[], bool]) -> bool: ...

    def write_file(self, line: int, path: str, content: str,
                   write: Callable[[], None]) -> None: ...

    def delete_file(self, line: int, path: str,
                    delete: Callable[[], None]) -> None: ...

    def env_read(self, line: int, name: str, value: str) -> str: ...

    def env_write(self, line: int, name: str, value: str) -> None: ...

    def standard_input(self, read: Callable[[], str]) -> str: ...

    def run_id(self, line: int, value: str) -> str: ...

    def clock(self, line: int, which: str,
              read: Callable[[str], str | float]) -> str | float: ...

    def wait(self, line: int, seconds: float,
             sleep: Callable[[float], None]) -> None: ...


class Recorder:
    """Runs for real, and writes down what happened."""

    replaying = False

    def __init__(self, identity: str = "",
                 policies: list[Any] | tuple[Any, ...] = ()) -> None:
        self.identity = identity
        # Which rules governed this run, by path and digest. A recording that
        # cannot say what constrained it proves a policy existed, never that
        # this run was subject to it.
        self.policies = list(policies)
        self.events: list[Event] = []
        self.secrets: dict[str, str] = {}          # plaintext -> name, for scrubbing
        self.stdout = ""
        self.stderr = ""
        self.status = 0

    def _append(self, event: Event) -> None:
        self.events.append(_scrub_event(event, self.secrets))

    # -- effects

    def note_secret(self, name: str, plaintext: str) -> None:
        if plaintext:
            self.secrets[plaintext] = name
        self._append({"kind": "secret", "name": name})

    def command(self, line: int, argv: list[str], stdin: str | None,
                folder: str | None,
                run: Callable[[], Effect]) -> Effect:
        """`run` performs the real thing and returns (stdout, stderr, status)."""
        try:
            stdout, stderr, status = run()
        except subprocess.TimeoutExpired:
            # Written down before it propagates. A command that ran out of
            # time still happened, and a recording without it made every
            # replay of a `try to run ... within` diverge at that line.
            self._append({
                "kind": "command", "line": line, "argv": list(argv),
                "stdin": _scrub(stdin, self.secrets),
                "folder": folder, "timed_out": True,
            })
            raise
        self._append({
            "kind": "command", "line": line, "argv": list(argv),
            "stdin": _scrub(stdin, self.secrets),
            "folder": folder,
            "stdout": _scrub(stdout, self.secrets),
            "stderr": _scrub(stderr, self.secrets),
            "status": status,
        })
        return stdout, stderr, status

    def read_file(self, line: int, path: str, read: Callable[[], str]) -> str:
        content = read()
        self._append({"kind": "read", "line": line, "path": path,
                            "content": _scrub(content, self.secrets)})
        return content

    def file_exists(self, line: int, path: str,
                    check: Callable[[], bool]) -> bool:
        answer = check()
        self._append({"kind": "exists", "line": line, "path": path,
                            "answer": answer})
        return answer

    def write_file(self, line: int, path: str, content: str,
                   write: Callable[[], None]) -> None:
        self._append({"kind": "write", "line": line, "path": path,
                            "content": _scrub(content, self.secrets)})
        write()

    def delete_file(self, line: int, path: str,
                    delete: Callable[[], None]) -> None:
        self._append({"kind": "delete", "line": line, "path": path})
        delete()

    def env_read(self, line: int, name: str, value: str) -> str:
        self._append({"kind": "env-read", "line": line, "name": name,
                            "value": _scrub(value, self.secrets)})
        return value

    def env_write(self, line: int, name: str, value: str) -> None:
        self._append({"kind": "env-write", "line": line, "name": name,
                            "value": _scrub(value, self.secrets)})

    def standard_input(self, read: Callable[[], str]) -> str:
        content = read()
        self._append({"kind": "stdin", "content": content})
        return content

    def run_id(self, line: int, value: str) -> str:
        self._append({"kind": "run-id", "line": line, "value": value})
        return value

    def clock(self, line: int, which: str,
              read: Callable[[str], str | float]) -> str | float:
        value = read(which)
        self._append({"kind": "clock", "line": line, "which": which,
                      "value": value})
        return value

    def wait(self, line: int, seconds: float,
             sleep: Callable[[float], None]) -> None:
        self._append({"kind": "wait", "line": line, "seconds": seconds})
        sleep(seconds)

    # -- the file

    def as_dict(self, script: str, argv: list[str]) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "script": script,
            # Top level as well as in the events, so a recording can be joined
            # to an audit log without being parsed.
            "run": self.identity,
            "policies": self.policies,
            "arguments": list(argv),
            "exit": self.status,
            "stdout": _scrub(self.stdout, self.secrets),
            "stderr": _scrub(self.stderr, self.secrets),
            "events": self.events,
        }

    def save(self, path: str, script: str, argv: list[str]) -> None:
        # Readable on purpose: a recording is meant to be committed and read
        # in a diff, and `\u00absecret db password\u00bb` is not.
        with open(path, "w") as fh:
            json.dump(self.as_dict(script, argv), fh, indent=2,
                      ensure_ascii=False)
            fh.write("\n")


class Player:
    """Serves a recording back, and performs nothing.

    Events are consumed in order. Matching is on what a reader would call the
    identity of the effect: which program with which arguments, which path,
    and not on the line number, so a script may be reformatted or have
    comments added without every event failing to match.
    """

    replaying = True

    def __init__(self, recording: dict[str, Any]) -> None:
        self.recording = recording
        self.events = list(recording.get("events", []))
        self.position = 0
        # plaintext -> name, for matching.
        self.secrets: dict[str, str] = {}
        # Effects suppressed during replay.
        self.performed: list[tuple[str, Any]] = []
        self.divergences: list[Divergence] = []

    @classmethod
    def load(cls, path: str) -> Player:
        with open(path) as fh:
            recording = json.load(fh)
        if recording.get("schema") != SCHEMA_VERSION:
            raise Divergence(
                f"{path} is a version {recording.get('schema')} recording; "
                f"this frost understands version {SCHEMA_VERSION}")
        return cls(recording)

    # -- consuming

    def _next(self, kind: str, line: int | None, described: str) -> Event:
        while self.position < len(self.events):
            event = self.events[self.position]
            self.position += 1
            if event["kind"] == "secret":
                continue                        # carries no value to serve
            if event["kind"] != kind:
                raise Divergence(
                    f"the recording does next: {_describe(event)}\n"
                    f"    this run wants:      {described}",
                    line, _describe(event), described)
            return event
        raise Divergence(
            f"the recording ended, but this run still wants: {described}",
            line, None, described)

    def note_secret(self, name: str, plaintext: str) -> None:
        # Kept only to compare against. The recording holds the marker where
        # a secret reached a command's arguments, so this run's arguments are
        # scrubbed the same way before they are matched, or every replay of a
        # script that releases a secret would diverge on it.
        if plaintext:
            self.secrets[plaintext] = name

    def command(self, line: int, argv: list[str], stdin: str | None,
                folder: str | None,
                run: Callable[[], Effect]) -> Effect:
        argv = _scrub_event(list(argv), self.secrets)
        described = "run " + " ".join(argv)
        event = self._next("command", line, described)
        if list(event["argv"]) != list(argv):
            raise Divergence(
                f"the recording ran: {' '.join(event['argv'])}\n"
                f"    this run wants:  {' '.join(argv)}",
                line, " ".join(event["argv"]), " ".join(argv))
        if event.get("timed_out"):
            raise subprocess.TimeoutExpired(argv, 0)
        return event.get("stdout", ""), event.get("stderr", ""), \
            event.get("status", 0)

    def read_file(self, line: int, path: str, read: Callable[[], str]) -> str:
        event = self._next("read", line, f"read {path}")
        self._compare(event, "path", path, line, "read")
        return event.get("content", "")

    def file_exists(self, line: int, path: str,
                    check: Callable[[], bool]) -> bool:
        event = self._next("exists", line, f"check whether {path} exists")
        self._compare(event, "path", path, line, "check")
        return event.get("answer", False)

    def write_file(self, line: int, path: str, content: str,
                   write: Callable[[], None]) -> None:
        event = self._next("write", line, f"write {path}")
        self._compare(event, "path", path, line, "write")
        self.performed.append(("write", path))
        return None                       # deliberately not performed

    def delete_file(self, line: int, path: str,
                    delete: Callable[[], None]) -> None:
        event = self._next("delete", line, f"delete {path}")
        self._compare(event, "path", path, line, "delete")
        self.performed.append(("delete", path))
        return None

    def env_read(self, line: int, name: str, value: str) -> str:
        event = self._next("env-read", line, f"read the environment {name}")
        self._compare(event, "name", name, line, "read the environment")
        return event.get("value", "")

    def env_write(self, line: int, name: str, value: str) -> None:
        event = self._next("env-write", line, f"set the environment {name}")
        self._compare(event, "name", name, line, "set the environment")

    def standard_input(self, read: Callable[[], str]) -> str:
        event = self._next("stdin", None, "read the standard input")
        return event.get("content", "")

    def run_id(self, line: int, value: str) -> str:
        """The recorded run's id, not this one's.

        A replay that reported its own id would differ from the recording
        everywhere the script stamped it, which is exactly what a fixture is
        supposed to hold still.
        """
        event = self._next("run-id", line, "read the run id")
        return event.get("value", "")

    def clock(self, line: int, which: str,
              read: Callable[[str], str | float]) -> str | float:
        """The recorded reading, not a fresh one.

        A replay that re-read the clock would produce a different answer every
        time and no recording of a script that stamps a timestamp would ever
        replay clean.
        """
        event = self._next("clock", line, f"read the current {which}")
        self._compare(event, "which", which, line, "read the current")
        return event.get("value", "")

    def wait(self, line: int, seconds: float,
             sleep: Callable[[float], None]) -> None:
        """Recorded, and not performed. Replaying a script that backs off for
        thirty seconds should take no longer than the rest of the replay."""
        self._next("wait", line, f"wait {seconds} seconds")
        self.performed.append(("wait", seconds))

    def _compare(self, event: Event, field: str, actual: str,
                 line: int, verb: str) -> None:
        if event.get(field) != actual:
            raise Divergence(
                f"the recording would {verb} {event.get(field)!r}\n"
                f"    this run wants to {verb} {actual!r}",
                line, event.get(field), actual)

    # -- afterwards

    def unconsumed(self) -> list[Event]:
        """Events the recording had that this run never asked for."""
        return [e for e in self.events[self.position:] if e["kind"] != "secret"]


def _describe(event: Event) -> str:
    kind = event["kind"]
    if kind == "command":
        return "run " + " ".join(event.get("argv", []))
    if kind in ("read", "write", "delete", "exists"):
        return f"{kind} {event.get('path')}"
    if kind in ("env-read", "env-write"):
        return f"{kind} {event.get('name')}"
    if kind == "run-id":
        return "read the run id"
    if kind == "clock":
        return f"read the current {event.get('which')}"
    if kind == "wait":
        return f"wait {event.get('seconds')} seconds"
    return kind
