"""A generator of valid frost programs, for property tests.

Random *characters* almost never parse, so a character fuzzer only ever
exercises the rejection path. This walks the grammar instead and emits source
that is valid by construction, which is what makes the interesting properties
testable at all: the formatter round-trip, the totality of the auditor, and,
for the subset that touches nothing outside the process, the interpreter.

Every generator takes an explicit `rng`, so a failing seed reproduces exactly.
"""

import random

# Names built only from words outside HARD_WORDS, so they are always legal
# identifiers. Multi-word names are the frost idiom, so most of these are.
NAMES = [
    "alpha", "beta", "gamma", "delta", "counter", "total", "request count",
    "error total", "branch name", "log path", "user data", "line total",
    "word count", "first attempt", "last name", "match count",
]

PROGRAMS = ["echo", "true", "cat", "sort", "uniq", "grep", "wc", "date",
            "hostname", "printf", "head", "tail"]

FLAGS = ["-l", "-n", "-1", "--silent", "-c", "-r", "a.txt", "b.txt",
         "pattern", "hello", "{print $1}"]

TRANSFORMS = ["uppercase", "lowercase", "trimmed", "sorted", "reversed",
              "unique"]
SEPARATORS = ['"|"', '":"', '", "', '" -- "']

CHUNK_NOUNS = ["character", "word", "line", "item"]
CHUNK_PLURALS = {"character": "characters", "word": "words",
                 "line": "lines", "item": "items"}
ORDINALS = ["first", "second", "third", "fourth", "fifth"]

TEXTS = ["hello", "alpha beta gamma", "one,two,three", "a b c\\nd e f",
         "", "line one\\nline two", "  padded  ", "42", "3.5", "x"]

TIME_UNITS = ["seconds", "minutes", "milliseconds", "second", "ms"]


class Gen:
    """Generates valid frost.

    `safe=True` restricts output to statements with no effect outside the
    interpreter: no subprocesses, no file or stream writes, no deletes, no
    unbounded loops, so the result can actually be run in a test.
    """

    def __init__(self, rng=None, safe=False):
        self.rng = rng or random.Random(0)
        self.safe = safe
        self.scope = []
        self.handlers = []

    # ------------------------------------------------------------- helpers

    def pick(self, seq):
        return self.rng.choice(seq)

    def maybe(self, p=0.5):
        return self.rng.random() < p

    def fresh_name(self):
        name = self.pick(NAMES)
        if name not in self.scope:
            self.scope.append(name)
        return name

    def known_name(self):
        return self.pick(self.scope) if self.scope else self.fresh_name()

    @staticmethod
    def indent(lines, depth):
        pad = "    " * depth
        return [pad + l if l.strip() else l for l in lines]

    # --------------------------------------------------------- expressions

    def literal(self):
        kind = self.rng.randrange(3)
        if kind == 0:
            return str(self.rng.randint(0, 500))
        if kind == 1:
            return f"{self.rng.randint(0, 50)}.{self.rng.randint(0, 99)}"
        return f'"{self.pick(TEXTS)}"'

    def primary(self, depth):
        """Anything legal as a chunk source: no comparisons, no concatenation."""
        options = ["literal", "var", "it"]
        if depth > 0:
            options += ["chunk", "count", "length", "paren", "transform",
                        "chunk_list", "empty_list"]
        if not self.safe:
            options += ["file", "result", "env", "args", "secret"]
        if self.handlers and depth > 0:
            options += ["func_call"]
        choice = self.pick(options)

        if choice == "literal":
            return self.literal()
        if choice == "var":
            return self.known_name()
        if choice == "it":
            return "it"
        if choice == "result":
            return "the result"
        if choice == "args":
            return "the arguments"
        if choice == "env":
            return 'the environment variable "HOME"'
        if choice == "file":
            return 'file "{}"'.format(self.pick(["a.txt", "notes.log", "in.csv"]))
        if choice == "paren":
            return f"({self.expression(depth - 1)})"
        if choice == "length":
            return f"the length of {self.primary(depth - 1)}"
        if choice == "empty_list":
            return "the empty list"
        if choice == "secret":
            form = self.rng.randrange(3)
            if form == 0:
                return 'the secret "{}"'.format(self.pick(
                    ["db password", "api token", "deploy/key"]))
            if form == 1:
                return 'the secret environment variable "{}"'.format(self.pick(
                    ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"]))
            return 'the secret file "{}"'.format(self.pick(["id_rsa", ".netrc"]))
        if choice == "transform":
            return f"the {self.pick(TRANSFORMS)} {self.primary(depth - 1)}"
        if choice == "chunk_list":
            noun = CHUNK_PLURALS[self.pick(CHUNK_NOUNS)]
            return f"the {noun} of {self.primary(depth - 1)}"
        if choice == "func_call":
            name, arity = self.pick(self.handlers)
            if not arity:
                return f"the {name}"
            return "the {} of {}".format(
                name, ", ".join(self.primary(depth - 1) for _ in range(arity)))
        if choice == "count":
            noun = self.pick(CHUNK_NOUNS)
            return f"the number of {CHUNK_PLURALS[noun]} in {self.primary(depth - 1)}"
        return self.chunk(depth)

    def chunk(self, depth):
        noun = self.pick(CHUNK_NOUNS)
        source = self.primary(depth - 1)
        form = self.rng.randrange(5)
        if form == 0:
            return f"the {self.pick(ORDINALS)} {noun} of {source}"
        if form == 1:
            return "the {} {} of {}".format(
                self.pick(["last", "middle"]), noun, source)
        if form == 2:
            return f"{self.pick(ORDINALS)} {noun} of {source}"
        if form == 3:
            return f"{noun} {self.rng.randint(1, 5)} of {source}"
        lo = self.rng.randint(1, 3)
        return (f"{CHUNK_PLURALS[noun]} {lo} to "
                f"{lo + self.rng.randint(0, 3)} of {source}")

    def arithmetic(self, depth):
        left = self.primary(depth)
        for _ in range(self.rng.randint(0, 2)):
            # `/` and `^` are excluded: division by zero and huge powers are
            # runtime errors, not parse questions, and this feeds the runner.
            op = self.pick(["+", "-", "*"])
            left = f"{left} {op} {self.primary(depth)}"
        return left

    def expression(self, depth=2):
        depth = max(depth, 0)
        node = self.postfix(depth)
        for _ in range(self.rng.randint(0, 2)):
            node = "{} {} {}".format(node, self.pick(["&", "&&"]),
                                 self.postfix(depth))
        return node

    def postfix(self, depth):
        node = self.arithmetic(depth)
        for _ in range(self.rng.randint(0, 1)):
            node = "{} {} by {}".format(node, self.pick(["split", "joined"]),
                                    self.pick(SEPARATORS))
        return node

    def condition(self, depth=1):
        form = self.rng.randrange(8)
        left = self.primary(depth)
        if form == 0:
            return f"{left} is {self.primary(depth)}"
        if form == 1:
            return f"{left} is not {self.primary(depth)}"
        if form == 2:
            return f"{left} is greater than {self.primary(depth)}"
        if form == 3:
            return f"{left} is less than {self.primary(depth)}"
        if form == 4:
            return f"{left} is empty"
        if form == 5:
            return f"{left} contains {self.literal()}"
        if form == 6:
            return '{} is like "{}"'.format(left, self.pick(["*.tmp", "a*", "?x"]))
        return f"{left} starts with {self.literal()}"

    def boolean(self, depth=1):
        node = self.condition(depth)
        if self.maybe(0.25):
            node = "{} {} {}".format(node, self.pick(["and", "or"]),
                                 self.condition(depth))
        if self.maybe(0.1):
            node = f"not ({node})"
        return node

    # ---------------------------------------------------------- statements

    def statement(self, depth, in_loop=False):
        """Return a list of source lines for one statement."""
        kinds = ["put", "put_var", "arith", "if", "repeat_times",
                 "repeat_with", "repeat_each", "put_global", "ensure"]
        if in_loop:
            kinds += ["loop_control"]
        if self.handlers:
            kinds += ["call"]
        if not self.safe:
            kinds += ["run", "try_run", "pipe", "put_stream", "put_file",
                      "delete", "replace", "quit", "put_env", "put_folder"]
        if depth <= 0:
            kinds = [k for k in kinds
                     if k not in ("if", "repeat_times", "repeat_with",
                                  "repeat_each", "pipe", "ensure")]

        kind = self.pick(kinds)
        return getattr(self, "st_" + kind)(depth, in_loop)

    def st_put(self, depth, in_loop):
        return [f"put {self.expression()}"]

    def st_put_var(self, depth, in_loop):
        mode = self.pick(["into", "into", "into", "before", "after"])
        if mode == "into":
            return [f"put {self.expression()} into {self.fresh_name()}"]
        # `before`/`after` read the target first, so it must already exist.
        return [f"put {self.expression()} {mode} {self.known_name()}"]

    def st_put_global(self, depth, in_loop):
        # Globals must exist before they can be appended to, so this only
        # ever generates the creating form.
        return [f"put {self.expression()} into the global {self.fresh_name()}"]

    def st_put_env(self, depth, in_loop):
        mode = self.pick(["into", "after", "before"])
        return [f"put {self.expression()} {mode} the environment variable "
                f'"FROST_GEN_{self.rng.randint(1, 5)}"']

    def st_put_folder(self, depth, in_loop):
        return ['put "{}" into the current folder'.format(self.pick(
            ["/tmp", "/var/tmp", "build"]))]

    def st_ensure(self, depth, in_loop):
        # A cleanup block cannot use loop control: it runs after the loop is
        # long gone, so in_loop is deliberately not passed down.
        lines = ["ensure"]
        lines += self.indent(self.block(depth - 1, in_loop=False), 1)
        lines.append("end ensure")
        return lines

    def st_put_stream(self, depth, in_loop):
        return ["put {} into standard {}".format(
            self.expression(), self.pick(["output", "error"]))]

    def st_put_file(self, depth, in_loop):
        return ['put {} into file "{}"'.format(
            self.expression(), self.pick(["out.txt", "log/run.txt"]))]

    def st_arith(self, depth, in_loop):
        if not self.scope:
            return [f"put 0 into {self.fresh_name()}"]
        target = self.known_name()
        op = self.pick(["add", "subtract", "multiply", "divide"])
        joiner = {"add": "to", "subtract": "from",
                  "multiply": "into", "divide": "into"}[op]
        amount = self.rng.randint(1, 9)          # never zero: no divide by zero
        return [f"{op} {amount} {joiner} {target}"]

    def st_run(self, depth, in_loop):
        line = f'run "{self.pick(PROGRAMS)}"'
        if self.maybe():
            args = [(f'"{self.pick(FLAGS)}"') if self.maybe(0.7)
                    else self.known_name()
                    for _ in range(self.rng.randint(1, 3))]
            line += " with " + ", ".join(args)
        if self.maybe(0.25):
            line += f" reading {self.primary(1)}"
        if self.maybe(0.2):
            line += ' in folder "{}"'.format(self.pick(["/tmp", "build", "src"]))
        if self.maybe(0.3):
            line += (f" within {self.rng.randint(1, 60)} "
                     f"{self.pick(TIME_UNITS)}")
        if self.maybe(0.15):
            line += " showing output"
        return [line]

    def st_try_run(self, depth, in_loop):
        return ["try to " + self.st_run(depth, in_loop)[0]]

    def st_pipe(self, depth, in_loop):
        head = "pipe"
        if self.maybe(0.25):
            head += f" reading {self.primary(1)}"
        if self.maybe(0.2):
            head += ' in folder "{}"'.format(self.pick(["/tmp", "build"]))
        if self.maybe(0.3):
            head += (f" within {self.rng.randint(1, 60)} "
                     f"{self.pick(TIME_UNITS)}")
        if self.maybe(0.3):
            head = "try to " + head
        stages = []
        for _ in range(self.rng.randint(2, 4)):
            stage = f'run "{self.pick(PROGRAMS)}"'
            if self.maybe(0.6):
                stage += f' with "{self.pick(FLAGS)}"'
            stages.append(stage)
        return [head] + self.indent(stages, 1) + ["end pipe"]

    def st_if(self, depth, in_loop):
        lines = [f"if {self.boolean()} then"]
        lines += self.indent(self.block(depth - 1, in_loop), 1)
        if self.maybe(0.4):
            lines.append("else")
            lines += self.indent(self.block(depth - 1, in_loop), 1)
        lines.append("end if")
        return lines

    def st_repeat_times(self, depth, in_loop):
        lines = [f"repeat {self.rng.randint(1, 4)} times"]
        lines += self.indent(self.block(depth - 1, in_loop=True), 1)
        lines.append("end repeat")
        return lines

    def st_repeat_with(self, depth, in_loop):
        var = self.fresh_name()
        lo = self.rng.randint(1, 3)
        head = f"repeat with {var} from {lo} to {lo + 3}"
        if self.maybe(0.3):
            head += f" by {self.rng.choice([1, 2])}"
        lines = [head] + self.indent(self.block(depth - 1, in_loop=True), 1)
        lines.append("end repeat")
        return lines

    def st_repeat_each(self, depth, in_loop):
        noun = self.pick(CHUNK_NOUNS)
        var = self.fresh_name()
        source = (f'"{self.pick(TEXTS)}"') if self.safe \
            else self.primary(1)
        lines = [f"repeat for each {noun} in {source} as {var}"]
        lines += self.indent(self.block(depth - 1, in_loop=True), 1)
        lines.append("end repeat")
        return lines

    def st_loop_control(self, depth, in_loop):
        return [self.pick(["exit", "next"]) + " repeat"]

    def st_delete(self, depth, in_loop):
        return ['delete file "{}"'.format(self.pick(["tmp.txt", "old.log"]))]

    def st_replace(self, depth, in_loop):
        return ['replace "{}" with "{}" in {}'.format(
            self.pick(["a", "\\\\d+", "x+"]), self.pick(["b", "N"]),
            self.known_name())]

    def st_quit(self, depth, in_loop):
        return [f"quit with status {self.rng.randint(0, 3)}"]

    def st_call(self, depth, in_loop):
        name, arity = self.pick(self.handlers)
        line = name
        if arity:
            line += " with " + ", ".join(self.expression(0)
                                         for _ in range(arity))
        return [line]

    # -------------------------------------------------------------- blocks

    def block(self, depth, in_loop=False, min_statements=1, max_statements=3):
        lines = []
        for _ in range(self.rng.randint(min_statements, max_statements)):
            lines += self.statement(depth, in_loop)
        return lines or ["put 1"]

    def handler(self, depth):
        name = self.pick(["helper", "check value", "report", "tally up"])
        if any(n == name for n, _ in self.handlers):
            return []
        arity = self.rng.randint(0, 2)
        params = ["arg one", "arg two"][:arity]
        head = "to " + name
        if params:
            head += " with " + ", ".join(params)

        outer, self.scope = self.scope, list(params)
        try:
            # loop control cannot cross a handler boundary, hence in_loop=False
            body = self.block(depth - 1, in_loop=False)
            if self.maybe(0.5):
                body.append(f"return {self.expression(0)}")
        finally:
            self.scope = outer

        self.handlers.append((name, arity))
        return [head] + self.indent(body, 1) + ["end " + name]

    def program(self, depth=2, statements=None):
        self.scope = []
        self.handlers = []
        lines = []
        # Seed the scope so reads have something defined to find.
        for name in self.rng.sample(NAMES, 3):
            lines.append(f'put "{self.pick(TEXTS)}" into {name}')
            self.scope.append(name)
        for _ in range(self.rng.randint(0, 2)):
            lines += self.handler(depth)
        n = statements if statements is not None else self.rng.randint(2, 6)
        for _ in range(n):
            lines += self.statement(depth)
        return "\n".join(lines) + "\n"


def programs(count, seed=0, safe=False, depth=2):
    """`count` valid programs, deterministic in `seed`."""
    for i in range(count):
        yield Gen(random.Random(seed * 10_000 + i), safe=safe).program(depth)
