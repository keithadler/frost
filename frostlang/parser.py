"""Recursive-descent parser for frost.

The design constraint that shapes everything here: variable names are made of
ordinary English words separated by spaces (`error count`, `branch name`). That
only works if the keyword vocabulary is small and rigidly closed, so an
identifier can be defined as "a run of words that are not keywords".

HARD_WORDS below is that closed set. It is deliberately short. Chunk nouns
(line, word, item, character) are NOT in it, because `line count` has to be a
legal variable name; those are recognised contextually instead.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from . import ast as A
from .lexer import Token, tokenize

if TYPE_CHECKING:
    from .modules import Ceiling



class ParseError(Exception):
    """A refusal, with enough structure to be repaired mechanically.

    `code` is a stable identifier for the kind of mistake, which is what
    frostlang/diagnostics.py keys its repairs on, matching on the English
    message would break the moment someone improved the wording. `subject`
    and `candidates` carry the name that was wrong and the names that exist,
    for the two errors where "did you mean" is worth offering.
    """

    def __init__(self, msg: str, line: int, hint: str | None = None,
                 code: str | None = None, subject: str | None = None,
                 candidates: list[str] | set[str] | tuple[Any, ...] = ()) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line
        self.hint = hint
        self.code = code
        self.subject = subject
        self.candidates = tuple(candidates)
        self.offset: int | None = None


# Words that can never form part of an identifier.
HARD_WORDS = {
    "put", "into", "before", "after", "run", "with", "try", "to", "pipe",
    "end", "if", "then", "else", "repeat", "times", "while", "until", "for",
    "each", "as", "from", "of", "in", "quit", "the", "it", "and",
    "or", "not", "is", "are", "by", "contains", "starts", "ends", "at",
    "exit", "next", "add", "subtract", "multiply", "divide", "return",
    "matches", "like", "every", "replace", "within", "whole",
    "standard", "exists", "empty", "true", "false", "forever", "step",
    "delete", "greater", "less", "than", "least", "most",
    "global", "ensure", "reading", "split", "joined", "showing",
    "use", "which", "may",
}

# Recognised only after `the`, so they cost nothing from the identifier
# vocabulary: `sorted count` is still a perfectly good variable name.
TRANSFORMS = {"uppercase", "lowercase", "trimmed", "sorted", "reversed",
              "unique", "rounded", "absolute"}
AGGREGATES = {"sum", "largest", "smallest", "average"}
# Also only after `the current`, so `date` and `time` stay ordinary names.
CLOCK_READINGS = {"date", "time", "timestamp", "seconds"}

CHUNK_SINGULAR = {
    "character": "character", "char": "character",
    "word": "word",
    "line": "line",
    "item": "item",
    "match": "match",
}
CHUNK_PLURAL = {
    "characters": "character", "chars": "character",
    "words": "word",
    "lines": "line",
    "items": "item",
    "matches": "match",
}

ORDINALS = {
    "first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5,
    "sixth": 6, "seventh": 7, "eighth": 8, "ninth": 9, "tenth": 10,
}

# Shared with the policy checker, which compares a rule's bound against a
# timeout written in whatever unit the script happened to use.
TIME_UNITS: dict[str, float] = {
    "millisecond": 0.001, "milliseconds": 0.001, "ms": 0.001,
    "second": 1, "seconds": 1,
    "minute": 60, "minutes": 60,
    "hour": 3600, "hours": 3600,
}

STATEMENT_STARTERS = {
    "put", "run", "try", "pipe", "if", "repeat", "quit", "to", "return",
    "add", "subtract", "multiply", "divide", "exit", "next", "delete",
    "ensure", "use", "wait",
}

# What an import may allow a module to do. The vocabulary is the policy
# language's, pointed inward: the same words mean the same things whether a
# rule is constraining a script from outside or an import is constraining a
# module from above.
CEILING_VERBS = {"run", "read", "write", "delete", "set", "change"}


class Parser:
    def __init__(self, src: str) -> None:
        self.toks = tokenize(src)
        self.i = 0
        # Whether the `if` just parsed was the single-line form, which is how
        # an `else if` chain knows whether its `end if` is still owed.
        self.last_if_was_single_line = False
        # How many `repeat` blocks enclose the statement being parsed. Reset
        # to zero inside a handler body, so loop control cannot reach across a
        # call boundary and break the caller's loop.
        self.loop_depth = 0
        # Set while reading the amount of a timeout. Time units are not
        # reserved words, `second line` has to stay a legal name, so a name
        # would otherwise swallow the unit and leave `within limit seconds`
        # unparseable.
        self.reading_timeout = False

    # ------------------------------------------------------------ token utils

    @property
    def cur(self) -> Token:
        return self.toks[self.i]

    def peek(self, offset: int = 0) -> Token:
        j = self.i + offset
        return self.toks[j] if j < len(self.toks) else self.toks[-1]

    def at_word(self, *words: str, offset: int = 0) -> bool:
        t = self.peek(offset)
        return t.kind == "WORD" and t.value in words

    def at_op(self, *ops: str, offset: int = 0) -> bool:
        t = self.peek(offset)
        return t.kind == "OP" and t.value in ops

    def advance(self) -> Token:
        t = self.cur
        self.i += 1
        return t

    def expect_word(self, word: str, hint: str | None = None,
                    code: str | None = None) -> Token:
        if not self.at_word(word):
            raise ParseError(
                f"expected {word!r} but found {self.describe(self.cur)}",
                self.cur.line, hint, code=code)
        return self.advance()

    def expect_op(self, op: str) -> Token:
        if not self.at_op(op):
            raise ParseError(
                f"expected {op!r} but found {self.describe(self.cur)}",
                self.cur.line)
        return self.advance()

    @staticmethod
    def describe(t: Token) -> str:
        if t.kind == "NL":
            return "end of line"
        if t.kind == "EOF":
            return "end of script"
        return repr(t.value)

    def skip_newlines(self) -> None:
        while self.cur.kind == "NL":
            self.advance()

    def end_of_statement(self) -> bool:
        return self.cur.kind in ("NL", "EOF")

    def expect_end_of_statement(self) -> None:
        if not self.end_of_statement():
            raise ParseError(
                f"unexpected {self.describe(self.cur)} at end of statement",
                self.cur.line)
        if self.cur.kind == "NL":
            self.advance()

    # ---------------------------------------------------------------- program

    def parse_program(self) -> list[A.Node]:
        stmts = []
        self.skip_newlines()
        try:
            while self.cur.kind != "EOF":
                stmts.append(self.parse_statement())
                self.skip_newlines()
        except ParseError as e:
            # Where the parser stopped, so a diagnostic can report a column.
            # Best effort: the token may have advanced past the real cause.
            if e.offset is None:
                e.offset = self.cur.col
            raise
        return stmts

    def parse_block(self, *terminators: str) -> list[A.Node]:
        """Parse statements until `end <terminator>`. Does not consume `end`."""
        stmts: list[A.Node] = []
        self.skip_newlines()
        while True:
            if self.cur.kind == "EOF":
                raise ParseError(
                    f"missing 'end {terminators[0]}' before end of script",
                    self.cur.line)
            if self.at_word("end"):
                return stmts
            if self.at_word("else"):
                return stmts
            stmts.append(self.parse_statement())
            self.skip_newlines()

    # ------------------------------------------------------------- statements

    def parse_statement(self) -> A.Node:
        t = self.cur
        if t.kind != "WORD":
            raise ParseError(
                f"a statement must start with a word, found {self.describe(t)}",
                t.line)

        w = t.value
        if w == "put":
            return self.parse_put()
        if w == "wait":
            return self.parse_wait()
        if w == "run":
            return self.parse_run(checked=True)
        if w == "try":
            return self.parse_try()
        if w == "pipe":
            return self.parse_pipe(checked=True)
        if w == "if":
            return self.parse_if()
        if w == "repeat":
            return self.parse_repeat()
        if w == "quit":
            return self.parse_quit()
        if w == "to":
            return self.parse_handler()
        if w == "return":
            return self.parse_return()
        if w in ("add", "subtract", "multiply", "divide"):
            return self.parse_arith()
        if w in ("exit", "next"):
            return self.parse_loop_control()
        if w == "delete":
            return self.parse_delete()
        if w == "replace":
            return self.parse_replace()
        if w == "ensure":
            return self.parse_ensure()
        if w == "use":
            return self.parse_use()
        return self.parse_call()

    # put ------------------------------------------------------------------

    def parse_put(self) -> A.Put:
        line = self.advance().line          # 'put'
        expr = self.parse_expression()
        mode = "into"
        target: A.Target | None = None
        if self.at_word("into", "before", "after"):
            mode = self.advance().value
            target = self.parse_target()
        fields = self.parse_optional_fields()
        self.expect_end_of_statement()
        return A.Put(expr, target, mode, fields, line)

    def parse_optional_fields(self) -> list[str] | None:
        """`with fields "status", "number"`: the shape the author claims.

        Two things follow from one declaration. The field names become
        checkable, so `the "staus" of build` is a mistake `--check` catches
        rather than one that silently reads as empty at three in the morning.
        And the payload is verified the moment it is parsed, so a server that
        stopped sending a field fails at the line that read it instead of
        somewhere further down wearing a different disguise.
        """
        if not (self.at_word("with") and self.at_word("fields", offset=1)):
            return None
        self.advance()
        self.advance()
        names = []
        while True:
            token = self.cur
            if token.kind != "STR":
                raise ParseError(
                    "a field name has to be written out in full",
                    token.line,
                    hint='write: with fields "status", "number": a name '
                         'built at runtime could not be checked, which is the '
                         'whole point of declaring it',
                    code="field-must-be-literal")
            self.advance()
            if token.value in names:
                raise ParseError(f"{token.value!r} is declared twice",
                                 token.line)
            names.append(token.value)
            if self.at_op(","):
                self.advance()
                self.skip_continuation()
                continue
            return names

    def parse_wait(self) -> A.Wait:
        """`wait 3 seconds`: the unit is required, as it is for `within`.

        A bare number would read as 3 of something and mean milliseconds on
        one machine and seconds on another. The same argument as timeouts.
        """
        line = self.advance().line
        self.reading_timeout = True
        try:
            amount = self.parse_additive()
        finally:
            self.reading_timeout = False
        if not (self.cur.kind == "WORD" and self.cur.value in TIME_UNITS):
            raise ParseError(
                "a wait needs a unit", self.cur.line,
                hint="try: wait 3 seconds / wait 500 milliseconds",
                code="wait-needs-a-unit")
        scale = TIME_UNITS[self.advance().value]
        self.expect_end_of_statement()
        if scale != 1:
            amount = A.BinOp("*", amount, A.Lit(scale), line)
        return A.Wait(amount, line)

    def parse_target(self) -> A.Target:
        if self.at_word("standard"):
            self.advance()
            if self.at_word("output", "error"):
                return A.StreamTarget(self.advance().value)
            raise ParseError(
                "expected 'standard output' or 'standard error'",
                self.cur.line)
        if self.at_word("file"):
            self.advance()
            return A.FileTarget(self.parse_expression())
        if self.at_word("the"):
            # `the global x`, `the environment variable "N"`, `the current
            # folder`: each the writable counterpart of a readable form.
            line = self.advance().line
            if self.at_word("global"):
                self.advance()
                return A.GlobalTarget(
                    self.parse_identifier(target_position=True))
            if self.at_word("environment"):
                self.advance()
                self.expect_word("variable")
                return A.EnvTarget(self.parse_primary())
            if self.at_word("current"):
                self.advance()
                self.expect_word("folder")
                return A.FolderTarget()
            if self.cur.kind == "STR" or self.at_op("("):
                key = self.parse_primary()
                self.expect_word("of", hint='write: put "ok" into the '
                                            '"status" of summary')
                return A.FieldTarget(key, self.parse_assign_target())
            raise ParseError(
                f"cannot assign to 'the {self.describe(self.cur)[1:-1]}'"
                if self.cur.kind == "WORD" else "expected something writable",
                line,
                hint="the writable ones are: the global <name> / "
                     'the environment variable "NAME" / the current folder / '
                     'the "key" of <record>')
        return A.VarTarget(self.parse_identifier(target_position=True))

    def parse_assign_target(self) -> A.VarTarget | A.GlobalTarget:
        """A variable or an explicit global, for `add`/`subtract`/`replace`."""
        if self.at_word("the") and self.at_word("global", offset=1):
            self.advance()
            self.advance()
            return A.GlobalTarget(self.parse_identifier(target_position=True))
        return A.VarTarget(self.parse_identifier(target_position=True))

    def parse_identifier(self, target_position: bool = False) -> str:
        """A run of non-keyword words joined by single spaces.

        In target position (after `into`) chunk nouns are not treated as the
        start of a chunk expression, so `put 3 into line count` works.
        Genuinely reserved words are still rejected, with a message that says
        which word is the problem.
        """
        words: list[str] = []
        first = True
        while self.cur.kind == "WORD":
            w = self.cur.value
            if w in HARD_WORDS:
                break
            if self.reading_timeout and words and w in TIME_UNITS:
                break                      # the unit closes the amount
            # Stop before something that starts a new construct.
            if (not first and not target_position
                    and (w in CHUNK_SINGULAR or w in CHUNK_PLURAL)):
                nxt = self.peek(1)
                if nxt.kind == "NUM" or (nxt.kind == "WORD"
                                         and nxt.value in ORDINALS):
                    break
            words.append(self.advance().value)
            first = False
        if not words and self.at_word("global"):
            raise ParseError(
                "'global' is a reserved word", self.cur.line,
                hint="to reach a global from inside a handler, write "
                     "'the global <name>'",
                code="global-is-reserved")
        if (target_position and words and self.cur.kind == "WORD"
                and self.cur.value in HARD_WORDS
                # `with fields ...` legitimately follows a target name. Any
                # other reserved word there is still the mistake this catches.
                and not (self.cur.value == "with"
                         and self.at_word("fields", offset=1))):
            # e.g. `put "" into error times`: `times` belongs to `repeat`.
            raise ParseError(
                f"{self.cur.value!r} is a reserved word and cannot be part of "
                f"a name", self.cur.line,
                hint=f"pick another word, such as "
                     f"{' '.join(words)} list")
        if not words:
            raise ParseError(
                f"expected a name but found {self.describe(self.cur)}",
                self.cur.line)
        return " ".join(words)

    # run / pipe -----------------------------------------------------------

    def parse_run(self, checked: bool = True) -> A.Run:
        line = self.expect_word("run").line
        program = self.parse_expression()
        args = []
        if self.at_word("with"):
            self.advance()
            args.append(self.parse_expression())
            while self.at_op(","):
                self.advance()
                self.skip_continuation()
                args.append(self.parse_expression())
        stdin, folder, timeout, streaming = self.parse_command_tail()
        self.check_command_line_mistake(program, args, line)
        self.expect_end_of_statement()
        return A.Run(program, args, checked, timeout, stdin, folder,
                     streaming, line)

    def parse_command_tail(
            self,
    ) -> tuple[A.Node | None, A.Node | None, A.Node | None, bool]:
        """The optional clauses that may follow a run or a pipe.

        `reading EXPR` puts text on the child's standard input, `in folder
        EXPR` chooses its working directory, `within N seconds` gives it a
        deadline, and `showing output` lets it write straight to the terminal.
        Any order is accepted; each may appear once.
        """
        stdin = folder = timeout = None
        streaming = False
        while True:
            if self.at_word("showing"):
                line = self.advance().line
                self.expect_word("output",
                                 hint="write: run \"make\" showing output")
                if streaming:
                    raise ParseError("only one 'showing output' is allowed",
                                     line)
                streaming = True
                continue
            if self.at_word("reading"):
                line = self.advance().line
                if stdin is not None:
                    raise ParseError("only one 'reading' clause is allowed",
                                     line)
                stdin = self.parse_expression()
                continue
            if self.at_word("in") and self.at_word("folder", offset=1):
                line = self.advance().line
                self.advance()
                if folder is not None:
                    raise ParseError("only one 'in folder' clause is allowed",
                                     line)
                folder = self.parse_expression()
                continue
            if self.at_word("within"):
                if timeout is not None:
                    raise ParseError("only one timeout is allowed",
                                     self.cur.line)
                timeout = self.parse_optional_timeout()
                continue
            return stdin, folder, timeout, streaming

    def parse_optional_timeout(self) -> A.Node | None:
        """`within 30 seconds`: an optional tail on run and pipe."""
        if not self.at_word("within"):
            return None
        self.advance()
        self.reading_timeout = True
        try:
            amount = self.parse_additive()
        finally:
            self.reading_timeout = False
        if not (self.cur.kind == "WORD" and self.cur.value in TIME_UNITS):
            raise ParseError(
                "a timeout needs a unit", self.cur.line,
                hint="try: within 30 seconds / within 2 minutes / "
                     "within 500 milliseconds",
                code="timeout-needs-a-unit")
        scale = TIME_UNITS[self.advance().value]
        if scale == 1:
            return amount
        return A.BinOp("*", amount, A.Lit(scale), amount.line)

    def skip_continuation(self) -> None:
        # Allow an argument list to wrap onto the next line after a comma.
        while self.cur.kind == "NL":
            self.advance()

    @staticmethod
    def check_command_line_mistake(program: A.Node, args: list[A.Node],
                                   line: int) -> None:
        """Catch `run "ls -la"`: the single most likely beginner error."""
        if isinstance(program, A.Lit) and isinstance(program.value, str):
            text = program.value
            if not args and (" " in text.strip()):
                suggestion = suggest_run(text)
                raise ParseError(
                    "run takes a program name, not a command line",
                    line,
                    hint=f"did you mean:  {suggestion}",
                    code="run-takes-a-program-name")

    def parse_try(self) -> A.Run | A.Pipe:
        line = self.expect_word("try").line
        self.expect_word("to", hint="write 'try to run ...' or 'try to pipe'")
        if self.at_word("run"):
            command = self.parse_run(checked=False)
            command.line = line
            return command
        if self.at_word("pipe"):
            pipe = self.parse_pipe(checked=False)
            pipe.line = line
            return pipe
        raise ParseError("only 'run' and 'pipe' can be tried", line)

    def parse_pipe(self, checked: bool = True) -> A.Pipe:
        line = self.expect_word("pipe").line
        stdin, folder, timeout, streaming = self.parse_command_tail()
        if streaming:
            raise ParseError(
                "a pipe cannot show its output; its last stage writes into "
                "'it'", line)
        self.expect_end_of_statement()
        stages = []
        self.skip_newlines()
        while not self.at_word("end"):
            if self.cur.kind == "EOF":
                raise ParseError("missing 'end pipe'", line)
            if not self.at_word("run"):
                raise ParseError(
                    "every stage of a pipe must be a 'run' statement",
                    self.cur.line)
            stages.append(self.parse_run(checked=True))
            self.skip_newlines()
        self.expect_word("end")
        self.expect_word("pipe")
        self.expect_end_of_statement()
        if len(stages) < 2:
            raise ParseError("a pipe needs at least two stages", line)
        for st in stages:
            if st.timeout is not None:
                raise ParseError(
                    "put the timeout on the pipe, not on a stage", st.line,
                    hint="write 'pipe within 30 seconds'")
            if st.stdin is not None:
                raise ParseError(
                    "only the pipe itself can read input; a stage reads from "
                    "the stage before it", st.line,
                    hint="write 'pipe reading <text>'")
            if st.folder is not None:
                raise ParseError(
                    "put the folder on the pipe, not on a stage", st.line,
                    hint="write 'pipe in folder <path>'")
            if st.streaming:
                raise ParseError(
                    "a pipe stage cannot show its output; it feeds the next "
                    "stage", st.line)
        return A.Pipe(stages, checked, timeout, stdin, folder, line)

    # if -------------------------------------------------------------------

    def parse_if(self) -> A.If:
        line = self.expect_word("if").line
        cond = self.parse_expression()
        self.expect_word("then",
                         hint="an 'if' condition is followed by 'then'",
                         code="missing-then")

        # Single-line form: if X then <statement>
        if not self.end_of_statement():
            stmt = self.parse_statement()
            self.last_if_was_single_line = True
            return A.If(cond, [stmt], None, line)

        self.expect_end_of_statement()
        then_block = self.parse_block("if")
        else_block: list[A.Node] | None = None

        if self.at_word("else"):
            self.advance()
            if self.at_word("if"):
                else_block = [self.parse_if()]
                # A block-form `else if` closes the whole chain with its own
                # `end if`. A single-line one has no `end if` of its own, so
                # the chain's is still owed: returning here accepted the chain
                # with none, and refused it with one.
                if not self.last_if_was_single_line:
                    return A.If(cond, then_block, else_block, line)
            else:
                self.expect_end_of_statement()
                else_block = self.parse_block("if")

        self.expect_word("end")
        self.expect_word("if")
        self.expect_end_of_statement()
        self.last_if_was_single_line = False
        return A.If(cond, then_block, else_block, line)

    # repeat ---------------------------------------------------------------

    def parse_repeat(self) -> A.Node:
        line = self.expect_word("repeat").line

        if self.at_word("forever"):
            self.advance()
            self.expect_end_of_statement()
            block = self.parse_loop_body()
            self.close_repeat()
            return A.RepeatForever(block, line)

        if self.at_word("while", "until"):
            until = self.advance().value == "until"
            cond = self.parse_expression()
            self.expect_end_of_statement()
            block = self.parse_loop_body()
            self.close_repeat()
            return A.RepeatWhile(cond, block, until, line)

        if self.at_word("with"):
            self.advance()
            var = self.parse_identifier()
            self.expect_word("from")
            start = self.parse_expression()
            self.expect_word("to")
            stop = self.parse_expression()
            step = None
            if self.at_word("by", "step"):
                self.advance()
                step = self.parse_expression()
            self.expect_end_of_statement()
            block = self.parse_loop_body()
            self.close_repeat()
            return A.RepeatWith(var, start, stop, step, block, line)

        if self.at_word("for"):
            self.advance()
            self.expect_word("each")
            kind = self.expect_chunk_noun()
            self.expect_word("in", hint="'repeat for each line in <source> as <name>'")
            source = self.parse_expression()
            self.expect_word("as",
                             hint="name the loop variable: '... as this line'")
            var = self.parse_identifier()
            self.expect_end_of_statement()
            block = self.parse_loop_body()
            self.close_repeat()
            return A.RepeatForEach(kind, source, var, block, line)

        # repeat <n> times
        count = self.parse_expression()
        self.expect_word("times")
        self.expect_end_of_statement()
        block = self.parse_loop_body()
        self.close_repeat()
        return A.RepeatTimes(count, block, line)

    def parse_loop_body(self) -> list[A.Node]:
        self.loop_depth += 1
        try:
            return self.parse_block("repeat")
        finally:
            self.loop_depth -= 1

    def close_repeat(self) -> None:
        self.expect_word("end")
        self.expect_word("repeat")
        self.expect_end_of_statement()

    def expect_chunk_noun(self) -> str:
        if self.cur.kind == "WORD":
            w = self.cur.value
            if w in CHUNK_SINGULAR:
                self.advance()
                return CHUNK_SINGULAR[w]
            if w in CHUNK_PLURAL:
                self.advance()
                return CHUNK_PLURAL[w]
        raise ParseError(
            "expected 'character', 'word', 'line' or 'item'", self.cur.line)

    def parse_loop_control(self) -> A.Node:
        w = self.advance()
        self.expect_word("repeat")
        if self.loop_depth == 0:
            raise ParseError(
                f"'{w.value} repeat' is not inside a repeat block", w.line,
                hint="loop control cannot cross a handler boundary; "
                     "return a value and let the caller decide")
        self.expect_end_of_statement()
        return A.ExitRepeat(w.line) if w.value == "exit" else A.NextRepeat(w.line)

    # misc statements ------------------------------------------------------

    def parse_quit(self) -> A.Quit:
        line = self.advance().line
        status = None
        if self.at_word("with"):
            self.advance()
            self.expect_word("status")
            status = self.parse_expression()
        self.expect_end_of_statement()
        return A.Quit(status, line)

    def parse_return(self) -> A.Return:
        line = self.advance().line
        expr = None if self.end_of_statement() else self.parse_expression()
        self.expect_end_of_statement()
        return A.Return(expr, line)

    def parse_arith(self) -> A.Arith:
        tok = self.advance()
        op = tok.value
        amount = self.parse_expression()
        if op == "subtract":
            self.expect_word("from")
        elif op in ("multiply", "divide"):
            self.expect_word("into")
        else:
            self.expect_word("to")
        target = self.parse_assign_target()
        self.expect_end_of_statement()
        return A.Arith(op, amount, target, tok.line)

    def parse_use(self) -> A.Use:
        """`use "path" for the a, the b [which may run "x", "y" and ...]`."""
        line = self.expect_word("use").line

        if self.cur.kind != "STR":
            raise ParseError(
                "a module path must be written out in full", line,
                hint='use "lib/text.frost" for the ..., the path cannot be '
                     "a variable or an expression, because an import that is "
                     "decided at runtime cannot be reviewed before it runs",
                code="module-path-must-be-literal")
        path = self.advance().value

        names = []
        self.expect_word("for",
                         hint='name what you are importing: '
                              'use "lib/db.frost" for the connect',
                         code="import-needs-a-name-list")
        while True:
            self.expect_word("the",
                             hint="each imported handler is named with 'the': "
                                  "for the connect, the migrate")
            names.append(self.parse_identifier())
            if not self.at_op(","):
                break
            self.advance()
            self.skip_continuation()

        ceiling = None
        if self.at_word("which"):
            self.advance()
            self.expect_word("may")
            ceiling = self.parse_ceiling()

        self.expect_end_of_statement()
        if len(set(names)) != len(names):
            raise ParseError(
                f"{path!r} is imported with the same name twice", line)
        return A.Use(path, names, ceiling, line)

    def parse_ceiling(self) -> Ceiling:
        """`run "psql", "pg_dump" and write "/tmp/*"`: what a module may do.

        Commas separate the subjects of one verb; `and` separates verbs. So
        `run "a", "b" and write "c"` is two allowances, not three.
        """
        from .modules import Ceiling
        ceiling = Ceiling()
        while True:
            if self.cur.kind != "WORD" or self.cur.value not in CEILING_VERBS:
                # The vocabulary is small and closed, so a near miss can be
                # named. It was listed as underivable when the only thing to
                # compare against was the author's intent; comparing against
                # five known verbs is the same job `no-handler-named` does.
                raise ParseError(
                    f"expected something a module may do, found "
                    f"{self.describe(self.cur)}", self.cur.line,
                    hint='try: which may run "psql" / read "*.sql" / '
                         'write "/tmp/*" / set "PGHOST" / change folder',
                    code="unknown-capability",
                    subject=(self.cur.value if self.cur.kind == "WORD"
                             else None),
                    candidates=sorted(CEILING_VERBS))
            verb = self.advance().value

            if verb == "change":
                self.expect_word("folder")
                ceiling.change_folder = True
            elif verb == "read" and self.at_word("secret"):
                self.advance()
                ceiling.secrets.extend(self.parse_ceiling_subjects())
            else:
                getattr(ceiling, {"run": "programs", "read": "reads",
                                  "write": "writes", "delete": "deletes",
                                  "set": "env"}[verb]).extend(
                    self.parse_ceiling_subjects())

            if not self.at_word("and"):
                return ceiling
            self.advance()

    def parse_ceiling_subjects(self) -> list[str]:
        subjects = []
        while True:
            if self.cur.kind != "STR":
                raise ParseError(
                    "an allowance names what it allows, in quotes",
                    self.cur.line,
                    hint='which may run "psql", "pg_dump"')
            subjects.append(self.advance().value)
            if not self.at_op(","):
                return subjects
            self.advance()

    def parse_ensure(self) -> A.Ensure:
        line = self.expect_word("ensure").line
        self.expect_end_of_statement()
        block = self.parse_block("ensure")
        self.expect_word("end")
        self.expect_word("ensure")
        self.expect_end_of_statement()
        if not block:
            raise ParseError("an empty 'ensure' block cleans nothing up", line)
        return A.Ensure(block, line)

    def parse_delete(self) -> A.DeleteFile:
        line = self.advance().line
        self.expect_word("file")
        path = self.parse_expression()
        self.expect_end_of_statement()
        return A.DeleteFile(path, line)

    def parse_replace(self) -> A.Replace:
        line = self.advance().line
        pattern = self.parse_expression()
        self.expect_word("with", hint='replace "old" with "new" in <name>')
        replacement = self.parse_expression()
        self.expect_word("in")
        target = self.parse_assign_target()
        self.expect_end_of_statement()
        return A.Replace(pattern, replacement, target, line)

    def parse_handler(self) -> A.HandlerDef:
        line = self.expect_word("to").line
        name = self.parse_identifier()
        params = []
        if self.at_word("with"):
            self.advance()
            params.append(self.parse_identifier())
            while self.at_op(","):
                self.advance()
                params.append(self.parse_identifier())
        self.expect_end_of_statement()
        outer_depth = self.loop_depth
        self.loop_depth = 0
        try:
            block = self.parse_block(name)
        finally:
            self.loop_depth = outer_depth
        self.expect_word("end")
        end_name = self.parse_identifier()
        if end_name != name:
            raise ParseError(
                f"handler {name!r} is closed by 'end {end_name}'", self.cur.line,
                hint=f"write 'end {name}'")
        self.expect_end_of_statement()
        return A.HandlerDef(name, params, block, line)

    def parse_call(self) -> A.Call:
        line = self.cur.line
        name = self.parse_identifier()
        args = []
        if self.at_word("with"):
            self.advance()
            args.append(self.parse_expression())
            while self.at_op(","):
                self.advance()
                args.append(self.parse_expression())
        self.expect_end_of_statement()
        return A.Call(name, args, line)

    # ------------------------------------------------------------ expressions

    def parse_expression(self) -> A.Node:
        return self.parse_or()

    def parse_or(self) -> A.Node:
        left = self.parse_and()
        while self.at_word("or"):
            line = self.advance().line
            left = A.Logical("or", left, self.parse_and(), line)
        return left

    def parse_and(self) -> A.Node:
        left = self.parse_not()
        while self.at_word("and"):
            line = self.advance().line
            left = A.Logical("and", left, self.parse_not(), line)
        return left

    def parse_not(self) -> A.Node:
        if self.at_word("not"):
            line = self.advance().line
            return A.UnaryOp("not", self.parse_not(), line)
        return self.parse_comparison()

    COMPARE_SYMBOLS: ClassVar[dict[str, str]] = {
        "=": "=", "!=": "is not", "<": "<", ">": ">", "<=": "<=", ">=": ">="}

    def parse_comparison(self) -> A.Node:
        left = self.parse_concat()

        if self.at_word("exists"):
            line = self.advance().line
            return A.FileExists(left, line)
        if self.at_word("is") and self.at_word("a", offset=1) \
                and self.at_word("folder", offset=2):
            line = self.advance().line
            self.advance()
            self.advance()
            return A.FolderExists(left, line)

        if self.cur.kind == "OP" and self.cur.value in self.COMPARE_SYMBOLS:
            op = self.COMPARE_SYMBOLS[self.advance().value]
            return A.Compare(op, left, self.parse_concat(), self.cur.line)

        if self.at_word("is"):
            line = self.advance().line
            negate = False
            if self.at_word("not"):
                self.advance()
                negate = True
            if self.at_word("empty"):
                self.advance()
                return A.Compare("is not empty" if negate else "is empty",
                                 left, None, line)
            if self.at_word("greater"):
                self.advance()
                self.expect_word("than")
                op = ">"
            elif self.at_word("less"):
                self.advance()
                self.expect_word("than")
                op = "<"
            elif self.at_word("at"):
                self.advance()
                if self.at_word("least"):
                    self.advance()
                    op = ">="
                else:
                    self.expect_word("most")
                    op = "<="
            elif self.at_word("like"):
                self.advance()
                like = A.IsLike(left, self.parse_concat(), line)
                return A.UnaryOp("not", like, line) if negate else like
            elif self.at_word("in"):
                self.advance()
                op = "in"
            else:
                op = "="
            right = self.parse_concat()
            node = A.Compare(op, left, right, line)
            if negate:
                return A.UnaryOp("not", node, line)
            return node

        if self.at_word("contains"):
            line = self.advance().line
            return A.Compare("contains", left, self.parse_concat(), line)

        if self.at_word("matches"):
            line = self.advance().line
            return A.Matches(left, self.parse_concat(), line)

        if self.at_word("starts", "ends"):
            which = self.advance().value
            self.expect_word("with")
            return A.Compare(f"{which} with", left, self.parse_concat(),
                             self.cur.line)

        return left

    def parse_concat(self) -> A.Node:
        left = self.parse_postfix()
        while self.at_op("&", "&&"):
            op = self.advance()
            left = A.BinOp(op.value, left, self.parse_postfix(), op.line)
        return left

    def parse_postfix(self) -> A.Node:
        """`X split by "|"` and `X joined by ", "`, which chain.

        These take a delimiter the chunk grammar cannot express, the chunk
        nouns cover whitespace, newlines and commas, and nothing else.
        """
        node = self.parse_additive()
        while True:
            if self.at_word("split"):
                line = self.advance().line
                self.expect_word("by", hint='write: X split by "|"')
                node = A.SplitBy(node, self.parse_additive(), line)
                continue
            if self.at_word("joined"):
                line = self.advance().line
                self.expect_word("by", hint='write: X joined by ", "')
                node = A.JoinedBy(node, self.parse_additive(), line)
                continue
            return node

    def parse_additive(self) -> A.Node:
        left = self.parse_multiplicative()
        while self.at_op("+", "-"):
            op = self.advance()
            left = A.BinOp(op.value, left, self.parse_multiplicative(), op.line)
        return left

    def parse_multiplicative(self) -> A.Node:
        left = self.parse_unary()
        while self.at_op("*", "/", "^"):
            op = self.advance()
            left = A.BinOp(op.value, left, self.parse_unary(), op.line)
        return left

    def parse_unary(self) -> A.Node:
        if self.at_op("-"):
            line = self.advance().line
            return A.UnaryOp("-", self.parse_unary(), line)
        return self.parse_primary()

    # primary --------------------------------------------------------------

    def parse_primary(self) -> A.Node:
        t = self.cur

        if t.kind == "NUM":
            self.advance()
            return A.Lit(t.value, t.line)

        if t.kind == "STR":
            self.advance()
            return A.Lit(t.value, t.line)

        if t.kind == "OP" and t.value == "(":
            self.advance()
            expr = self.parse_expression()
            self.expect_op(")")
            return expr

        if t.kind != "WORD":
            raise ParseError(
                f"expected a value but found {self.describe(t)}", t.line)

        if t.value == "each":
            # Only meaningful inside a `by` clause; the interpreter says so
            # if it turns up anywhere else. `each` is already reserved, so
            # the sort key costs nothing from the name vocabulary.
            self.advance()
            return A.EachRef(t.line)

        w = t.value

        if w == "it":
            self.advance()
            return A.ItRef(t.line)
        if w == "empty":
            self.advance()
            return A.Lit("", t.line)
        if w == "true":
            self.advance()
            return A.Lit(True, t.line)
        if w == "false":
            self.advance()
            return A.Lit(False, t.line)
        if w == "the":
            return self.parse_the()
        if w == "every":
            self.advance()
            if not self.at_word("match"):
                raise ParseError(
                    "expected 'every match of ...'", t.line)
            self.advance()
            self.expect_word("of")
            pattern = self.parse_chunk_source()
            self.expect_word("in")
            return A.EveryMatch(pattern, self.parse_chunk_source(), t.line)
        if w == "file" and (self.peek(1).kind == "STR"
                            or self.at_op("(", offset=1)):
            self.advance()
            return A.FileRef(self.parse_primary(), t.line)

        # Bare chunk expression: `line 3 of x`, `words 2 to 4 of x`
        chunk = self.try_parse_bare_chunk()
        if chunk is not None:
            return chunk

        name = self.parse_identifier()
        return A.Var(name, t.line)

    def try_parse_bare_chunk(self) -> A.Chunk | None:
        t = self.cur
        if t.kind != "WORD":
            return None
        w = t.value

        # `first word of X`, `last line of X`, `any item of X`: the article
        # is optional. Only treated as a chunk when a chunk noun follows, so
        # names like `last name` and `first attempt` are unaffected.
        if w in ORDINALS or w in ("last", "middle", "any"):
            nxt = self.peek(1)
            if nxt.kind == "WORD" and (nxt.value in CHUNK_SINGULAR
                                       or nxt.value in CHUNK_PLURAL):
                self.advance()
                index = A.Lit(ORDINALS[w], t.line) if w in ORDINALS else w
                kind = self.expect_chunk_noun()
                return A.Chunk(kind, index, None,
                               self.parse_chunk_of(kind), t.line)
            return None

        noun = CHUNK_SINGULAR.get(w) or CHUNK_PLURAL.get(w)
        if noun is None:
            return None
        nxt = self.peek(1)
        is_index = (
            nxt.kind == "NUM"
            or (nxt.kind == "WORD" and nxt.value in ORDINALS)
            # `word -1 of s` counts back from the end.
            or (nxt.kind == "OP" and nxt.value == "-"
                and self.peek(2).kind == "NUM")
        )
        if not is_index:
            return None
        self.advance()
        start = self.parse_index()
        end = None
        if self.at_word("to"):
            self.advance()
            end = self.parse_index()
        source = self.parse_chunk_of(noun)
        return A.Chunk(noun, start, end, source, t.line)

    def parse_chunk_of(self, kind: str) -> A.Node:
        """Read the `of X` tail. Implicit for match groups."""
        if kind == "match" and not self.at_word("of"):
            return A.MatchGroups(self.cur.line)
        self.expect_word("of")
        return self.parse_chunk_source()

    def parse_index(self) -> A.Node:
        if self.cur.kind == "WORD" and self.cur.value in ORDINALS:
            return A.Lit(ORDINALS[self.advance().value], self.cur.line)
        return self.parse_additive()

    def parse_chunk_source(self) -> A.Node:
        """The source of a chunk binds tightly: no comparisons, no concat."""
        return self.parse_primary()

    def parse_tight_value(self) -> A.Node:
        """Like a chunk source, but a leading minus is allowed.

        `the rounded -2.6` has to work, and a chunk source stops at a primary,
        which never includes a sign. Binding is otherwise the same: `the
        double of n - 1` is `(the double of n) - 1`, exactly as `the first
        word of a & b` is `(the first word of a) & b`.
        """
        return self.parse_unary()

    def parse_the(self) -> A.Node:
        line = self.expect_word("the").line

        if self.at_word("result"):
            self.advance()
            return A.ResultRef(line)

        if self.at_word("whole"):
            self.advance()
            self.expect_word("match")
            return A.WholeMatch(line)

        # `the matches` is the capture groups; `the matches of X` is the list
        # form handled with the other plural chunk nouns below.
        if self.at_word("matches") and not self.at_word("of", offset=1):
            self.advance()
            return A.MatchGroups(line)

        if self.at_word("arguments"):
            self.advance()
            return A.ArgList(line)

        if self.at_word("standard"):
            self.advance()
            self.expect_word("input",
                             hint="'the standard input' is what was piped "
                                  "into the script")
            return A.StdInRef(line)

        # `the secret ...`: three sources, one seal. Gated by `the`, so
        # `secret count` is still an ordinary variable name.
        if self.at_word("secret"):
            self.advance()
            if self.at_word("environment"):
                self.advance()
                self.expect_word("variable")
                return A.SecretEnvRef(self.parse_primary(), line)
            if self.at_word("file"):
                self.advance()
                return A.SecretFileRef(self.parse_primary(), line)
            return A.SecretRef(self.parse_primary(), line)

        # `the "status" of report` and `the (key) of report`. Gated on the
        # token after `the` being a string or a parenthesis, so every existing
        # `the <word>` form is untouched and `status count` is still a name.
        if self.cur.kind == "STR" or self.at_op("("):
            key = self.parse_primary()
            self.expect_word("of", hint='write: the "status" of report')
            return A.FieldRef(key, self.parse_chunk_source(), line)

        if self.at_word("run") and self.at_word("id", offset=1):
            self.advance()
            self.advance()
            return A.RunIdRef(line)

        if self.at_word("error") and self.at_word("output", offset=1):
            self.advance()
            self.advance()
            return A.ErrorRef(line)

        if self.at_word("padded"):
            self.advance()
            value = self.parse_tight_value()
            self.expect_word("to", hint='write: the padded name to 12')
            width = self.parse_tight_value()
            side = "right"
            if self.at_word("on"):
                self.advance()
                self.expect_word("the")
                if not self.at_word("left", "right"):
                    raise ParseError(
                        "padding goes on the left or the right",
                        self.cur.line,
                        hint="the padded n to 8 on the left, for numbers")
                side = self.advance().value
            return A.Padded(value, width, side, line)

        if self.at_word("duration"):
            self.advance()
            self.expect_word("of")
            return A.DurationOf(self.parse_tight_value(), line)

        if self.at_word("json"):
            self.advance()
            if self.at_word("text"):
                self.advance()
                self.expect_word("of")
                return A.JsonTextOf(self.parse_tight_value(), line)
            self.expect_word("of", hint="'the json of X' parses X; "
                                        "'the json text of X' writes it")
            return A.JsonOf(self.parse_tight_value(), line)

        if self.at_word("keys") and self.at_word("of", offset=1):
            self.advance()
            self.advance()
            return A.KeysOf(self.parse_chunk_source(), line)

        if self.at_word("values") and self.at_word("of", offset=1):
            self.advance()
            self.advance()
            return A.ValuesOf(self.parse_chunk_source(), line)

        if self.at_word("empty") and self.at_word("record", offset=1):
            self.advance()
            self.advance()
            return A.EmptyRecord(line)

        if self.at_word("empty") and self.at_word("list", offset=1):
            self.advance()
            self.advance()
            return A.EmptyList(line)

        if self.cur.kind == "WORD" and self.cur.value in TRANSFORMS:
            op = self.advance().value
            if self.at_word("of"):        # `the sorted of X` reads badly but
                self.advance()            # nobody should have to remember that
            source = self.parse_tight_value()
            if op == "sorted" and self.at_word("by"):
                self.advance()
                return A.SortedBy(source, self.parse_tight_value(), line)
            return A.Transform(op, source, line)

        if self.cur.kind == "WORD" and self.cur.value in AGGREGATES:
            op = self.advance().value
            self.expect_word("of")
            return A.Aggregate(op, self.parse_tight_value(), line)

        # `the words of X`: a plural chunk noun with no index is the whole
        # set, as a list. Splitting falls out of the grammar already here.
        if (self.cur.kind == "WORD" and self.cur.value in CHUNK_PLURAL
                and self.at_word("of", offset=1)):
            kind = CHUNK_PLURAL[self.advance().value]
            self.advance()
            return A.ChunkList(kind, self.parse_chunk_source(), line)

        if self.at_word("current"):
            self.advance()
            if self.cur.kind == "WORD" and self.cur.value in CLOCK_READINGS:
                return A.ClockRef(self.advance().value, line)
            self.expect_word(
                "folder",
                hint="try: the current folder / the current date / "
                     "the current time / the current timestamp")
            return A.CurrentFolder(line)

        if self.at_word("global"):
            self.advance()
            return A.GlobalRef(self.parse_identifier(), line)

        if self.at_word("environment"):
            self.advance()
            self.expect_word("variable")
            return A.EnvRef(self.parse_primary(), line)

        if self.at_word("length"):
            self.advance()
            self.expect_word("of")
            return A.LengthOf(self.parse_chunk_source(), line)

        if self.at_word("number"):
            self.advance()
            self.expect_word("of")
            kind = self.expect_chunk_noun()
            if self.at_word("in", "of"):
                self.advance()
                return A.CountOf(kind, self.parse_chunk_source(), line)
            if kind == "match":
                return A.CountOf(kind, A.MatchGroups(line), line)
            raise ParseError(
                "expected 'in' after 'the number of ...'", self.cur.line)

        # the <ordinal> <chunk noun> of X   /   the last line of X
        if self.cur.kind == "WORD" and self.cur.value in ORDINALS:
            index = A.Lit(ORDINALS[self.advance().value], line)
            kind = self.expect_chunk_noun()
            return A.Chunk(kind, index, None, self.parse_chunk_of(kind), line)

        if self.at_word("last", "middle", "any"):
            which = self.advance().value
            kind = self.expect_chunk_noun()
            return A.Chunk(kind, which, None, self.parse_chunk_of(kind), line)

        # the <chunk noun> <n> of X  /  the <chunk nouns> <a> to <b> of X
        if self.cur.kind == "WORD" and (self.cur.value in CHUNK_SINGULAR
                                        or self.cur.value in CHUNK_PLURAL):
            kind = self.expect_chunk_noun()
            start = self.parse_index()
            end = None
            if self.at_word("to"):
                self.advance()
                end = self.parse_index()
            return A.Chunk(kind, start, end, self.parse_chunk_of(kind), line)

        # `the double of 5`: a handler used inside an expression. Last,
        # so every built-in form above wins the name.
        if self.cur.kind == "WORD" and self.cur.value not in HARD_WORDS:
            name = self.parse_identifier()
            if self.at_word("of"):
                self.advance()
                args = [self.parse_tight_value()]
                while self.at_op(","):
                    self.advance()
                    args.append(self.parse_tight_value())
                return A.FuncCall(name, args, line)
            # No `of`: a handler that takes nothing, if such a handler
            # exists. resolve_calls decides, and reports the original
            # "must be followed by a property or chunk" error if not.
            return A.FuncCall(name, [], line)

        raise ParseError(
            f"'the' must be followed by a property or chunk, "
            f"found {self.describe(self.cur)}", line,
            hint="try: the result / the first line of X / "
                 "the number of words in X / the length of X")


def collect_handler_names(tree: A.Node | list[A.Node], into: set[str]) -> None:
    into.update(node.name for node in A.walk(tree)
                if isinstance(node, A.HandlerDef))


def resolve_calls(stmts: list[A.Node], extra_names: Any = ()) -> list[A.Node]:
    """Reject `the <name> of X` when no handler of that name is defined.

    Without this the mistake would only surface when the line ran, which would
    quietly weaken `--check`: a typo in a rarely-taken branch would sail past
    it. Handlers may be defined after the call site, so this needs the whole
    tree and cannot be done while parsing.

    `extra_names` carries the handlers a file imported. A file that is part of
    a program cannot be resolved on its own, the names it may legally call
    are its own plus exactly what it imported, so a module's calls are
    resolved once the whole closure is known, against that file's table.
    """
    known = set(extra_names)
    collect_handler_names(stmts, known)

    for node in A.walk(stmts):
        if isinstance(node, A.FuncCall) and node.name not in known:
            if not node.args:
                # `the frobnitz` was never a call; it was a mistyped property.
                raise ParseError(
                    f"'the' must be followed by a property or chunk, found "
                    f"{node.name!r}", node.line,
                    hint="try: the result / the first line of X / "
                         "the number of words in X / the length of X")
            raise ParseError(
                f"there is no handler named {node.name!r}", node.line,
                hint=f"'the {node.name} of ...' calls a handler; define one "
                     f"with 'to {node.name} with ...', or check the spelling "
                     f"of a built-in property",
                code="no-handler-named", subject=node.name,
                candidates=known)
    return stmts


def resolve_fields(stmts: list[A.Node]) -> list[A.Node]:
    """Reject `the "staus" of build` when build was declared without it.

    Only names given a shape with `with fields` are checked, and only against
    a literal key. That is deliberately narrow: the declaration is the
    author's claim about the payload, so checking against it is checking the
    script against itself, which is sound. Guessing a shape from the JSON that
    happened to arrive during development would not be.

    It earns its place because of how a missing key behaves. Empty-on-missing
    is right for optional fields and lethal for typos: `the "staus" of build`
    reads as empty, the comparison against it quietly goes the wrong way, and
    nothing anywhere says the word `staus` was never a field.
    """
    def walk(stmts: list[A.Node], declared: dict[str, Any]) -> None:
        for node in stmts:
            for inner_node in A.walk(node):
                check_read(inner_node, declared)
            if isinstance(node, A.Put) and isinstance(node.target,
                                                      A.VarTarget):
                if node.fields:
                    declared[node.target.name] = list(node.fields)
                elif node.mode == "into":
                    # Reassigned without a claim, so the old shape no longer
                    # describes it. Forgetting this would report a mistake in
                    # code that is perfectly correct.
                    declared.pop(node.target.name, None)
            for inner in A.blocks(node):
                # A nested block: declarations inside it do not leak out.
                walk(inner, dict(declared))

    def check_read(node: A.Node, declared: dict[str, list[str]]) -> None:
        if isinstance(node, A.FieldRef) and isinstance(node.source, A.Var) \
                and isinstance(node.key, A.Lit):
            known = declared.get(node.source.name)
            if known is not None and node.key.value not in known:
                raise ParseError(
                    f"{node.source.name} has no field "
                    f"{node.key.value!r}", node.line,
                    hint=f"it was declared with: {', '.join(known)}",
                    code="no-such-field", subject=node.key.value,
                    candidates=known)

    walk(stmts, {})
    return stmts


def suggest_run(command_line: str) -> str:
    """`run "ls -la"` as it was meant: a program and a list of arguments.

    Each part is written back as a literal with the formatter's own quoting.
    Wrapping it in bare quotes turned an escaped backslash into an escape, so
    `a\\\\tb` came back as a tab, in a line `--repair` applies with confidence.
    """
    from .formatter import quote  # the formatter imports this module
    parts = command_line.split()
    return "run {} with {}".format(
        quote(parts[0]), ", ".join(quote(p) for p in parts[1:]))


def parse(src: str, resolve: bool = True) -> list[A.Node]:
    """Parse one file. `resolve=False` leaves handler names unchecked.

    A file that imports handlers cannot have its calls resolved in isolation,
    so the module loader parses without resolution and checks names once the
    whole import graph is known.
    """
    try:
        tree = Parser(src).parse_program()
    except RecursionError:
        # The parser is recursive descent, so a deep enough expression runs
        # out of Python stack before it runs out of grammar. That is still a
        # script frost will not read, and it should be told as one: the front
        # end promises an error with a line number, never a traceback.
        raise ParseError(
            "this is nested too deeply to read", 1,
            hint="split the expression across several statements with put "
                 "... into ...") from None
    # Field shapes are a fact about one file, so they are checked whether or
    # not handler names can be: a module is parsed without resolution, and a
    # typo inside it is still a typo.
    resolve_fields(tree)
    return resolve_calls(tree) if resolve else tree
