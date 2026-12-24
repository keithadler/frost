"""What a script was approved to do, and whether it still fits.

`--frozen` asks *is this byte-identical to what I reviewed?* That is the right
question for a vendored module and the wrong one for a script a model
regenerates: every regeneration trips it, so you re-lock every time, and
re-locking every time means the check has stopped telling you anything.

This asks the question that survives regeneration: **did it get more powerful
than what was approved?**

    frost --approve deploy.frost        record what it may do today
    frost --as-approved deploy.frost    refuse if it gained a capability

## The attack this is for

Not injection. frost already makes a value unable to become syntax, and that
closes the case where hostile text flows into a command. It does nothing about
the case where an agent *reads* something hostile and then writes perfectly
valid frost that obeys it: the script parses, formats canonically, and would
survive any grammar. The model is not confused about syntax. It has been
persuaded to use authority it legitimately holds.

A policy file answers that by being written by a person, ahead of time, out of
band from generation. But a policy has to be written, and most repositories
will not have one on day one. A baseline needs no rules at all: it records
what the script already did on the day somebody read it, and fails the build
when a later version does more. The comparison is against the reviewer's own
past judgement rather than against a security model they had to author.

## Widening only

A capability that disappears is fine and is not reported. A capability that
appears is a widening, and under `--as-approved` it refuses. That asymmetry is
the whole point: a script that stops touching the network needs no ceremony,
and one that starts touching it needs a human.

Line numbers are deliberately absent. A baseline that changed when a comment
moved would be re-approved reflexively, and a check people re-approve without
reading is worse than no check, because it launders exactly the change it was
meant to catch.

What is not recorded: how long a script waits, and which exit codes it can
return. Neither is authority: a script that sleeps longer is slower, not more
powerful, and putting them here would produce churn that trains people to
approve without looking.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, TypeAlias

if TYPE_CHECKING:
    from .audit import Capabilities


SCHEMA = 1
RUNTIME = "(built at runtime)"

# Each entry is (key, heading): the heading is what a refusal says, so it has
# to read as a sentence: "it can now run curl".
SETS = (
    ("programs", "run"),
    ("reaches", "reach"),
    ("arguments", "hand"),
    ("reads", "read"),
    ("writes", "write to"),
    ("deletes", "delete"),
    ("env_reads", "read the environment variable"),
    ("env_writes", "set the environment variable"),
    ("folder_changes", "work in"),
    ("secrets", "read the secret"),
    ("secret_releases", "let a secret leave the process"),
)


# Heading to the sorted names under it, plus the count of unknowable ones.
CapabilitySet: TypeAlias = dict[str, Any]


class BaselineError(Exception):
    def __init__(self, msg: str, hint: str | None = None) -> None:
        super().__init__(msg)
        self.msg = msg
        self.hint = hint


def capability_set(caps: Capabilities) -> CapabilitySet:
    """The manifest as comparable facts: no lines, no counts, no order."""
    def paths(pairs: list[Any]) -> list[Any]:
        return sorted({p or RUNTIME for p, _ in pairs})

    return {
        "programs": sorted({c.program or RUNTIME for c in caps.commands}),
        # Where it goes, not just what it runs. Without this, swapping the URL
        # a `curl` points at is invisible, and a persuaded model does not need
        # a new program, only a new destination.
        "reaches": sorted({h for h, _ in caps.reaches}),
        # And what it is given. An approved `tar` that is now pointed at
        # `~/.ssh` runs the same program and reaches nowhere new.
        "arguments": sorted({what for what, _ in caps.arguments}),
        "reads": paths(caps.reads),
        "writes": paths(caps.writes),
        "deletes": paths(caps.deletes),
        "env_reads": sorted({n or RUNTIME for n, _ in caps.env_reads}),
        "env_writes": sorted({n or RUNTIME for n, _ in caps.env_writes}),
        "folder_changes": paths(caps.folder_changes),
        "secrets": sorted({f"{n or RUNTIME} (from the {src})"
                           for n, src, _ in caps.secret_reads}),
        "secret_releases": sorted({_release(where, what)
                                   for where, what, _ in
                                   caps.secret_releases}),
        # Not a set: an unknowable name is a capability nobody can bound, so
        # more of them is more power even when no set gained a member.
        "unknowable": caps.dynamic,
    }


def _release(where: str, what: str | None) -> str:
    return {
        "argument": f"as an argument to {what or 'a program'}",
        "input": f"on the standard input of {what or 'a program'}",
        "file": f"written to {what or 'a file'}",
        "environment": f"in the environment variable {what}",
    }[where]


def predates_arguments(approved: CapabilitySet) -> bool:
    """Whether this was recorded before approvals covered arguments."""
    return "arguments" not in approved


# Said wherever an approval of that age is compared. Without it, a script
# nobody has touched is refused for something it always did, and the refusal
# reads as an accusation.
PREDATES = ("This approval was recorded by frost 0.11 or earlier, which did "
            "not note what programs are handed. Anything listed as handed may "
            "have been there when it was approved.")


def widenings(approved: CapabilitySet,
              current: CapabilitySet) -> list[str]:
    """Everything `current` can do that `approved` did not allow.

    Order is the order of SETS, so a refusal reads the same way every time.

    An approval from before arguments were recorded cannot vouch for any, so
    the ones that can be named are gained and somebody reads them once. The
    ones built at runtime are let by there: they name nothing to read, most
    scripts have one, and refusing nearly every approval in existence over a
    line that says "something" is how the check gets switched off.
    """
    from .audit import RUNTIME_ARGUMENT, RUNTIME_FOLDER
    out = []
    for key, verb in SETS:
        gained = [v for v in current.get(key, [])
                  if v not in set(approved.get(key, []))]
        if key == "arguments" and predates_arguments(approved):
            gained = [v for v in gained if not v.startswith(
                (RUNTIME_ARGUMENT, RUNTIME_FOLDER))]
        for value in gained:
            out.append(f"it can now {verb} {value}")

    before = approved.get("unknowable", 0)
    now = current.get("unknowable", 0)
    if now > before:
        out.append(
            f"it now builds {now} name(s) at runtime, up from {before}: "
            f"a name nobody can read ahead of time is a capability nobody "
            f"can bound")
    return out


def narrowings(approved: CapabilitySet,
               current: CapabilitySet) -> list[str]:
    """Capabilities that went away. Reported by `--approve`, never refused."""
    out = []
    for key, verb in SETS:
        lost = [v for v in approved.get(key, [])
                if v not in set(current.get(key, []))]
        for value in lost:
            # "needs to" rather than conjugating the verb. Adding an "s"
            # produced "it no longer reachs" and "leave the processs": the
            # headings are phrases, not verbs, and there is no rule that
            # inflects all of them correctly.
            out.append(f"it no longer needs to {verb} {value}")
    return out


# ------------------------------------------------------------------ the file

def path_for(script: str) -> str:
    return script + ".approved"


def write(script: str, caps: Capabilities, path: str | None = None,
          sign_with: Any = None, approver: str | None = None,
          commit: str | None = None) -> dict[str, Any]:
    payload = {"schema": SCHEMA, "script": script,
               "capabilities": capability_set(caps)}
    if commit:
        payload["commit"] = commit
    if sign_with:
        from . import signing
        payload = signing.sign(payload, sign_with, approver or "unnamed")
    with open(path or path_for(script), "w") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return payload


def read(path: str) -> CapabilitySet:
    try:
        with open(path) as fh:
            payload = json.load(fh)
    except FileNotFoundError:
        raise BaselineError(
            f"there is no approval at {path}",
            hint="record one with --approve, read what it says, and commit it")
    except ValueError as e:
        raise BaselineError(f"{path} is not a usable approval: {e}")

    if payload.get("schema") != SCHEMA:
        raise BaselineError(
            f"{path} is a version {payload.get('schema')} approval; this "
            f"frost writes version {SCHEMA}",
            hint="re-approve with --approve, after reading what changed")
    if "capabilities" not in payload:
        raise BaselineError(
            f"{path} records no capabilities",
            hint="re-approve with --approve")
    return payload["capabilities"]


def read_whole(path: str) -> dict[str, Any]:
    """The approval as stored, signature and all, for verification."""
    import json as _json
    try:
        with open(path) as fh:
            return _json.load(fh)
    except FileNotFoundError:
        raise BaselineError(
            f"there is no approval at {path}",
            hint="record one with --approve, read what it says, and commit it")
    except ValueError as e:
        raise BaselineError(f"{path} is not a usable approval: {e}")
