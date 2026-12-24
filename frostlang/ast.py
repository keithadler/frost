"""AST node definitions for frost, and the one way to walk them."""
# SPDX-License-Identifier: MIT

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeAlias

if TYPE_CHECKING:
    from .modules import Ceiling


class Node:
    """Anything the parser can put in a tree.

    `line` is a plain class attribute rather than a field, so the few nodes
    that never carry one (the assignment targets) still answer the question,
    and `vars(node)` stays exactly the fields the node declares.
    """
    line: int = 0


def _gather(items: list[Any], into: list[Node]) -> None:
    """The nodes in a list field, however nested the list is."""
    for item in items:
        if isinstance(item, Node):
            into.append(item)
        elif isinstance(item, list):
            _gather(item, into)


def children(node: Node) -> list[Node]:
    """The nodes directly under `node`, in the order they were written."""
    found: list[Node] = []
    for value in vars(node).values():
        if isinstance(value, Node):
            found.append(value)
        elif isinstance(value, list):
            _gather(value, found)
    return found


def walk(tree: Node | Iterable[Node]) -> list[Node]:
    """Every node in a tree, each before anything beneath it.

    Every question the analysis asks is a question about all of the tree, and
    each one used to carry its own copy of this recursion. A copy that forgot
    to descend into lists would have understated a manifest without failing.

    A stack rather than recursion, so depth costs memory and not Python
    frames; and lists rather than generators, because this runs over every
    small expression in a script and resuming nested generators was a third
    of the time an audit took.
    """
    stack = [tree] if isinstance(tree, Node) else list(tree)[::-1]
    found: list[Node] = []
    while stack:
        node = stack.pop()
        found.append(node)
        under = children(node)
        if under:
            under.reverse()
            stack += under
    return found


def blocks(node: Node) -> Iterator[list[Any]]:
    """The non-empty lists of nodes under `node`: its bodies and arguments."""
    for value in vars(node).values():
        if (isinstance(value, list) and value
                and all(isinstance(item, Node) for item in value)):
            yield value


# ---------------------------------------------------------------- expressions

@dataclass
class Lit(Node):
    value: Any
    line: int = 0


@dataclass
class Var(Node):
    name: str
    line: int = 0


@dataclass
class ItRef(Node):
    line: int = 0


@dataclass
class ResultRef(Node):
    line: int = 0


@dataclass
class ErrorRef(Node):
    """`the error output`: what the last command wrote to standard error."""
    line: int = 0


@dataclass
class EmptyRecord(Node):
    line: int = 0


@dataclass
class FieldRef(Node):
    key: Node
    source: Node
    line: int = 0


@dataclass
class FieldTarget(Node):
    key: Node
    source: VarTarget | GlobalTarget


@dataclass
class JsonOf(Node):
    expr: Node
    line: int = 0


@dataclass
class JsonTextOf(Node):
    expr: Node
    line: int = 0


@dataclass
class KeysOf(Node):
    expr: Node
    line: int = 0


@dataclass
class ValuesOf(Node):
    expr: Node
    line: int = 0


@dataclass
class RunIdRef(Node):
    """`the run id`: this execution's identity, stable for the whole run."""
    line: int = 0


@dataclass
class ClockRef(Node):
    """`the current date` and friends. A reading, not a constant."""
    which: str
    line: int = 0


@dataclass
class Wait(Node):
    seconds: Node
    line: int = 0


@dataclass
class BinOp(Node):
    op: str
    left: Node
    right: Node
    line: int = 0


@dataclass
class UnaryOp(Node):
    op: str
    operand: Node
    line: int = 0


@dataclass
class Compare(Node):
    op: str
    left: Node
    right: Node | None         # None for `is empty` and `is not empty`
    line: int = 0


@dataclass
class Logical(Node):
    op: str
    left: Node
    right: Node
    line: int = 0


@dataclass
class Chunk(Node):
    """A chunk expression: `the third word of X`, `lines 2 to 5 of X`."""
    kind: str                  # character | word | line | item
    start: Node | str          # expression, or the strings 'last'/'middle'/'any'
    end: Node | None           # expression for ranges, else None
    source: Node
    line: int = 0


@dataclass
class CountOf(Node):
    kind: str
    source: Node
    line: int = 0


@dataclass
class LengthOf(Node):
    source: Node
    line: int = 0


@dataclass
class FileRef(Node):
    path: Node
    line: int = 0


@dataclass
class FileExists(Node):
    path: Node
    line: int = 0


@dataclass
class FolderExists(Node):
    path: Node
    line: int = 0


@dataclass
class Padded(Node):
    value: Node
    width: Node
    side: str = "right"
    line: int = 0


@dataclass
class DurationOf(Node):
    seconds: Node
    line: int = 0


@dataclass
class SortedBy(Node):
    """`the sorted X by <key>`, where `each` is the item being weighed."""
    source: Node
    key: Node
    line: int = 0


@dataclass
class EachRef(Node):
    line: int = 0


@dataclass
class EnvRef(Node):
    name: Node
    line: int = 0


@dataclass
class CurrentFolder(Node):
    line: int = 0


@dataclass
class GlobalRef(Node):
    """`the global total`: reads past a handler's local of the same name."""
    name: str
    line: int = 0


@dataclass
class ArgList(Node):
    """`the arguments`: command line arguments as a list value."""
    line: int = 0


@dataclass
class StdInRef(Node):
    """`the standard input`: everything piped into the script."""
    line: int = 0


@dataclass
class SecretRef(Node):
    """`the secret "db password"`: a value read from the keystore.

    Which secrets a script asks for is a capability, so it is reported by
    --explain and can be refused by a policy or by the role before the script
    runs at all.
    """
    name: Node
    line: int = 0


@dataclass
class SecretEnvRef(Node):
    """`the secret environment variable "GITHUB_TOKEN"`: sealed on read."""
    name: Node
    line: int = 0


@dataclass
class SecretFileRef(Node):
    """`the secret file "~/.ssh/id_rsa"`: sealed on read."""
    path: Node
    line: int = 0


@dataclass
class ChunkList(Node):
    """`the words of X`: every chunk at once, as a list.

    The singular form addresses one chunk; the plural with no index is the
    whole set. That makes splitting fall out of the grammar already there.
    """
    kind: str                  # character | word | line | item
    source: Node
    line: int = 0


@dataclass
class EmptyList(Node):
    """`the empty list`: something to append to."""
    line: int = 0


@dataclass
class Transform(Node):
    """`the uppercase X`: one value in, one value out."""
    op: str                    # uppercase | lowercase | trimmed | sorted
                               # | reversed | unique | rounded | absolute
    source: Node
    line: int = 0


@dataclass
class Aggregate(Node):
    """`the sum of X`: a list of numbers in, one number out."""
    op: str                    # sum | largest | smallest | average
    source: Node
    line: int = 0


@dataclass
class SplitBy(Node):
    """`X split by "|"`: text to a list on any delimiter."""
    source: Node
    separator: Node
    line: int = 0


@dataclass
class JoinedBy(Node):
    """`X joined by ", "`: a list back to text."""
    source: Node
    separator: Node
    line: int = 0


@dataclass
class FuncCall(Node):
    """`the double of 5`: a handler called from inside an expression."""
    name: str
    args: list[Node] = field(default_factory=list)
    line: int = 0


# ----------------------------------------------------------------- statements

@dataclass
class VarTarget(Node):
    name: str


@dataclass
class StreamTarget(Node):
    name: str          # output | error


@dataclass
class FileTarget(Node):
    path: Node


@dataclass
class GlobalTarget(Node):
    """`the global total` in target position, writes past the local scope."""
    name: str


@dataclass
class EnvTarget(Node):
    """`the environment variable "NAME"` in target position."""
    name: Node


@dataclass
class FolderTarget(Node):
    """`the current folder` in target position."""


Target: TypeAlias = (VarTarget | GlobalTarget | StreamTarget | FileTarget
                     | EnvTarget | FolderTarget | FieldTarget)


@dataclass
class Put(Node):
    expr: Node
    target: Target | None
    mode: str = "into"         # into | before | after
    # `with fields "a", "b"`: the shape the author says the value has. None
    # means no claim was made, which is not the same as claiming nothing.
    fields: list[str] | None = None
    line: int = 0


@dataclass
class Run(Node):
    program: Node
    args: list[Node] = field(default_factory=list)
    checked: bool = True
    timeout: Node | None = None
    stdin: Node | None = None     # `reading EXPR`: text on the child's stdin
    folder: Node | None = None    # `in folder EXPR`: the child's cwd
    streaming: bool = False         # `showing output`: inherit the terminal
    line: int = 0


@dataclass
class Pipe(Node):
    stages: list[Run] = field(default_factory=list)
    checked: bool = True
    timeout: Node | None = None
    stdin: Node | None = None     # feeds the first stage
    folder: Node | None = None    # applies to every stage
    line: int = 0


@dataclass
class Use(Node):
    """`use "lib/db.frost" for the connect which may run "psql"`.

    The path is a string literal and the parser enforces that: a computed
    import would put the import graph out of reach of static analysis, which
    is where every other guarantee in frost lives.

    `names` is explicit, so a collision between two modules is an error at
    load time rather than one silently shadowing the other. `ceiling` is the
    capability limit declared at the import site, empty means the module may
    do nothing but compute.
    """
    path: str
    names: list[str] = field(default_factory=list)
    ceiling: Ceiling | None = None         # None for a bare import
    line: int = 0


@dataclass
class Ensure(Node):
    """A cleanup block, registered when reached and run when the script ends.

    Registered blocks run in reverse order, whether the script finished, hit
    an error, quit, or was interrupted. This is what makes abort-on-failure
    survivable: a lock file taken on line 3 is still released.
    """
    block: list[Node] = field(default_factory=list)
    line: int = 0


@dataclass
class If(Node):
    cond: Node
    then_block: list[Node]
    else_block: list[Node] | None
    line: int = 0


@dataclass
class RepeatTimes(Node):
    count: Node
    block: list[Node]
    line: int = 0


@dataclass
class RepeatWith(Node):
    var: str
    start: Node
    stop: Node
    step: Node | None          # None counts towards `stop` by one
    block: list[Node]
    line: int = 0


@dataclass
class RepeatForEach(Node):
    kind: str
    source: Node
    var: str
    block: list[Node]
    line: int = 0


@dataclass
class RepeatWhile(Node):
    cond: Node
    block: list[Node]
    until: bool = False
    line: int = 0


@dataclass
class RepeatForever(Node):
    block: list[Node]
    line: int = 0


@dataclass
class ExitRepeat(Node):
    line: int = 0


@dataclass
class NextRepeat(Node):
    line: int = 0


@dataclass
class Quit(Node):
    status: Node | None
    line: int = 0


@dataclass
class HandlerDef(Node):
    name: str
    params: list[str]
    block: list[Node]
    line: int = 0


@dataclass
class Call(Node):
    name: str
    args: list[Node]
    line: int = 0


@dataclass
class Return(Node):
    expr: Node | None
    line: int = 0


@dataclass
class Arith(Node):
    """`add 1 to counter`, `subtract 2 from the global counter`."""
    op: str
    amount: Node
    target: VarTarget | GlobalTarget
    line: int = 0


@dataclass
class DeleteFile(Node):
    path: Node
    line: int = 0


# ------------------------------------------------------- pattern matching

@dataclass
class Matches(Node):
    """`X matches "regex"`: boolean, and records capture groups."""
    subject: Node
    pattern: Node
    line: int = 0


@dataclass
class IsLike(Node):
    """`X is like "*.tmp"`: shell-style glob, no regex knowledge needed."""
    subject: Node
    pattern: Node
    line: int = 0


@dataclass
class MatchGroups(Node):
    """The capture groups of the most recent successful match."""
    line: int = 0


@dataclass
class WholeMatch(Node):
    line: int = 0


@dataclass
class EveryMatch(Node):
    pattern: Node
    source: Node
    line: int = 0


@dataclass
class Replace(Node):
    pattern: Node
    replacement: Node
    target: VarTarget | GlobalTarget
    line: int = 0
