"""Capability boundaries the operating system enforces.

`--explain` and `--policy` answer a question about the *text* of a script.
They are sound about literals and honest about everything else: a path built
at runtime is reported as unknowable rather than guessed. That honesty is
also the gap. Once the script runs, an unknowable path is a real path, and
nothing was standing between it and the filesystem.

This closes that. A boundary is declared once, in the policy file, and the
runtime holds it:

    sandbox may run "git", "make"
    sandbox may read "*"
    sandbox may write "build/*", "/tmp/frost-*"

    frost --policy prod.policy --sandbox deploy.frost

A path the analyser could not resolve is still confined, because the
confinement does not depend on having resolved it.

## Two enforcers, and the difference matters

**Child processes are confined by the operating system.** On macOS through
`sandbox-exec`, on Linux through `bubblewrap`. Once a program is running
inside one of those, frost is not in the loop: the kernel refuses the read or
the write. That holds even if the program is malicious, even if frost has a
bug.

**frost's own file operations are confined by frost.** `put X into file
(path)` happens in this process, so the check is a check in the interpreter.
It is enforced by the same code that is being trusted to run the script at
all: which is a weaker claim, and this module says so rather than blurring
the two.

## What a program may read

What the boundary names, what it may write, and the system's own files: the
programs, libraries and settings that `SYSTEM_READS` lists, because a program
that cannot read its own interpreter does not start. Nothing else, so a home
folder and the keys in it are out of reach unless somebody named them. `sandbox
may read "*"` is how a policy says it does not want this limit.

On macOS a program can still learn that a file exists and how large it is, and
the names in the folder it starts in. Looking a path up is part of opening the
ones it is allowed. On Linux it sees none of that.

## What this cannot do

**Per-host network rules.** The obvious thing to want is *may reach
api.github.com and nothing else*. macOS's sandbox language filters on IP
literals, not names; Linux namespaces give you a network or no network. A
hostname allowlist needs a proxy, which is a different program. So network is
all-or-nothing here, `sandbox may reach the network` says exactly that, and a
per-host rule is **refused at parse time** rather than accepted and silently
under-enforced. A boundary that does not hold is worse than no boundary,
because someone relies on it.

**Machines that will not let a network namespace be entered.** bubblewrap
unshares the network and then configures a loopback interface inside it, and
where unprivileged user namespaces are restricted that second step is refused
bwrap exits before running anything. So `sandbox may reach the network` is
enforceable there and its absence is not. That is probed, not assumed, and a
boundary that needs isolation frost cannot enter is refused up front.

**Platforms without a backend.** If a boundary is declared and cannot be
enforced here, frost refuses to run. It does not warn and continue. The whole
value is that the guarantee is unconditional, and a guarantee with a
platform-shaped hole in it is a guarantee nobody can reason about.

**What another process does when asked.** The boundary holds a program and
everything it starts. A service that was already running, a keychain, a
container daemon, is outside it, and answers whoever may talk to it.

**Anything a permitted program then does.** A sandbox that may run `git` may
run every `git` subcommand. Confinement bounds the blast radius; it does not
read intent.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import atexit
import fnmatch
import functools
import glob
import os
import platform
import shutil
import subprocess
import tempfile
from typing import Any

BACKEND_NONE = "none"
BACKEND_MACOS = "sandbox-exec"
BACKEND_LINUX = "bubblewrap"

# The system's own files, which every program may read. Folders that belong to
# the machine rather than to anybody using it; no home folder, no temporary
# folder, and nothing under /var but the few entries programs look for by name.
SYSTEM_READS = {
    BACKEND_MACOS: (
        "/usr", "/bin", "/sbin", "/System", "/Library", "/Applications",
        "/opt", "/nix", "/dev", "/private/etc", "/private/var/select",
        "/private/var/db/dyld", "/private/var/db/timezone",
        "/private/var/db/xcode_select_link",
        "/private/var/run/resolv.conf"),
    BACKEND_LINUX: (
        "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
        "/etc", "/opt", "/nix", "/gnu", "/sys", "/home/linuxbrew/.linuxbrew",
        "/run/current-system", "/run/systemd/resolve"),
}

# Linux hands each matching file to bwrap by name, so there is a point where a
# pattern is really a folder.
MOST_MATCHES = 1000


class SandboxError(Exception):
    """A boundary was declared that cannot be held here."""

    def __init__(self, msg: str, hint: str | None = None) -> None:
        super().__init__(msg)
        self.msg = msg
        self.hint = hint


class Boundary:
    """What a script may do, as an allow-list.

    Deny-shaped policy rules cannot become a sandbox: `forbid writing to
    "/etc/*"` says nothing about what writing *is* allowed, and a sandbox
    needs the positive form. So the boundary is declared separately, in the
    same file, with the same vocabulary as a module's ceiling.
    """

    def __init__(self) -> None:
        self.programs: list[str] = []
        self.reads: list[str] = []
        self.writes: list[str] = []
        self.deletes: list[str] = []
        self.network = False
        self.declared = False        # was a `sandbox may ...` rule seen?

    @property
    def limits_reads(self) -> bool:
        """Whether anything is out of reach. `"*"` says nothing should be."""
        return not any(_is_everything(p) for p in self.reads)

    def allows_program(self, name: str) -> bool:
        return name is not None and _matches(name, self.programs)

    def allows_read(self, path: str | None) -> bool:
        return _matches(path, self.reads)

    def allows_write(self, path: str | None) -> bool:
        return _matches(path, self.writes)

    def allows_delete(self, path: str | None) -> bool:
        return _matches(path, self.deletes)

    def describe(self) -> str:
        parts = []
        for label, values in (("run", self.programs), ("read", self.reads),
                              ("write", self.writes), ("delete", self.deletes)):
            if values:
                parts.append(f"{label} " + ", ".join(f'"{v}"' for v in values))
        if self.network:
            parts.append("reach the network")
        return " and ".join(parts) if parts else "nothing"


def _matches(path: str | None, patterns: list[str]) -> bool:
    if path is None:
        return False
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


def _is_everything(pattern: str) -> bool:
    """`"*"`, with or without a slash before it."""
    bare = pattern.lstrip("/")
    return bool(bare) and not bare.strip("*")


# ------------------------------------------------------------- the backend

def detect_backend() -> str:
    """Which enforcement is available here, if any."""
    system = platform.system()
    if system == "Darwin" and shutil.which("sandbox-exec"):
        return BACKEND_MACOS
    if system == "Linux" and shutil.which("bwrap"):
        return BACKEND_LINUX
    return BACKEND_NONE


def describe_backend(backend: str | None = None) -> str:
    backend = backend or detect_backend()
    return {
        BACKEND_MACOS: "macOS sandbox-exec",
        BACKEND_LINUX: "Linux bubblewrap",
        BACKEND_NONE: "none available on this platform",
    }[backend]


def require_backend() -> str:
    backend = detect_backend()
    if backend == BACKEND_NONE:
        system = platform.system()
        raise SandboxError(
            f"no way to enforce a sandbox on {system}",
            hint="frost confines child processes with sandbox-exec on macOS "
                 "and bubblewrap on Linux. Install bubblewrap, or run without "
                 "--sandbox and accept that the boundary is not enforced.")
    return backend


@functools.cache
def network_isolation_works(backend: Any = None) -> bool:
    """Whether a network namespace can actually be entered here.

    Asked as a question rather than assumed, because the failure is invisible
    from the outside: bwrap dies while configuring loopback, so the command
    never runs, so nothing it was forbidden to do happens. That reads as
    flawless confinement. It is a sandbox that confines by not working.
    """
    backend = backend or detect_backend()
    if backend == BACKEND_MACOS:
        return True             # SBPL filters syscalls; no namespace to enter
    if backend != BACKEND_LINUX:
        return False
    try:
        done = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--unshare-net",
             "--die-with-parent", "/bin/sh", "-c", ":"],
            capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


@functools.cache
def read_limits_work(backend: Any = None) -> bool:
    """Whether a program can be kept from reading a file here.

    On Linux that takes more than keeping it from writing one: a new process
    namespace, and a /proc mounted for it. Some containers allow the first
    kind of confinement and refuse this one.
    """
    return self_test(backend)[0]


# ------------------------------------------------------- macOS: sandbox-exec

def macos_profile(boundary: Boundary, root: str,
                  folder: str | None = None) -> str:
    """A sandbox profile in SBPL.

    Reads, writes, deletes and network are denied unless the boundary named
    them, except that a program which cannot read its own interpreter,
    libraries or locale data does not start, so SYSTEM_READS stay readable.
    The kernel matches the file a path leads to, so a link into a home folder
    gets a program no further than the path itself would.
    """
    lines = [
        "(version 1)",
        ";; generated by frost: do not edit",
        "(allow default)",
        "(deny file-write*)",
        "(deny network*)",
    ]

    if boundary.limits_reads:
        lines.append("(deny file-read*)")
        # Looking a path up, without which no path can be opened.
        lines.append("(allow file-read-metadata)")
        lines.append('(allow file-read* (literal "/"))')
        for system in SYSTEM_READS[BACKEND_MACOS]:
            lines.append(f'(allow file-read* (subpath "{system}"))')
        # Every other file on the machine, by its longer name.
        lines.append('(deny file-read* (subpath "/System/Volumes/Data"))')
        # Where Apple's git, make and python3 remember which toolchain they
        # stand for. Unreadable, each of them complains before it works.
        lines.append('(allow file-read* (regex '
                     '#"^/private/var/folders/[^/]+/[^/]+/T/xcrun_db$"))')
        # The folder it starts in, for the names there and nothing inside:
        # asking where it is means opening it, and a shell asks first thing.
        lines.append(f'(allow file-read* (literal '
                     f'"{os.path.realpath(folder or root)}"))')
        for path in _program_files(boundary):
            lines.append(f'(allow file-read* (literal "{path}"))')
        for pattern in boundary.reads:
            lines.append(f"(allow file-read* {_sbpl_tree(pattern, root)})")
        for pattern in boundary.writes + boundary.deletes:
            lines.append(f"(allow file-read* {_sbpl_target(pattern, root)})")

    # A process needs somewhere to put its own temporary files, or ordinary
    # programs fail in ways that look like frost is broken.
    for pattern in ("/dev/null", "/dev/dtracehelper", "/dev/tty",
                    "/dev/urandom", "/dev/random"):
        lines.append(f'(allow file-write* (literal "{pattern}"))')

    for pattern in boundary.writes + boundary.deletes:
        lines.append(f"(allow file-write* {_sbpl_target(pattern, root)})")

    if boundary.network:
        lines.append("(allow network*)")

    return "\n".join(lines) + "\n"


def _sbpl_target(pattern: str, root: str) -> str:
    """One allow-list entry, as an SBPL filter.

    A glob becomes a subpath or a regex; a plain path becomes a literal.
    Relative patterns are anchored to the script's directory, so `build/*`
    means this project's build directory and not any other.
    """
    absolute = _anchor(pattern, root)
    if absolute.endswith("/*"):
        return f'(subpath "{absolute[:-2]}")'
    if any(ch in absolute for ch in "*?["):
        return f'(regex #"^{_glob_to_regex(absolute)}$")'
    return f'(literal "{absolute}")'


def _sbpl_tree(pattern: str, root: str) -> str:
    """The same for something to read, which covers what is inside it."""
    absolute = _anchor(pattern, root)
    absolute = absolute.removesuffix("/*")
    if any(ch in absolute for ch in "*?["):
        return f'(regex #"^{_glob_to_regex(absolute)}(/.*)?$")'
    return f'(subpath "{absolute}")'


def _program_files(boundary: Boundary) -> list[str]:
    """Where the programs a boundary names are installed.

    One in a home folder has to be readable to be started. Only the file: if
    it needs more of the folder it lives in, the policy has to say so.
    """
    found: dict[str, None] = {}
    for name in boundary.programs:
        path = shutil.which(name)
        if path:
            found[os.path.abspath(path)] = None
            found[os.path.realpath(path)] = None
    return list(found)


@functools.cache
def _anchor(pattern: str, root: str) -> str:
    """A boundary pattern as one absolute, symlink-free path.

    Resolving matters more than it looks. macOS matches sandbox rules against
    the real path, and `/tmp` and `/var` are both symlinks there, so a
    boundary written as `/tmp/build/*` produced a rule that could never match
    anything, and every write the boundary *allowed* was denied. The sandbox
    looked strict. It was broken.

    Resolved once and remembered. A program that may write in a folder could
    replace something in it with a link to a key, and resolving the pattern
    again for the next command would follow the link and allow the key.
    """
    pattern = os.path.expanduser(pattern)
    absolute = pattern if os.path.isabs(pattern) else os.path.join(root,
                                                                   pattern)
    return os.path.realpath(absolute)


def _glob_to_regex(pattern: str) -> str:
    out = []
    for ch in pattern:
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch in ".^$+(){}|\\[]":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


# ------------------------------------------------------ Linux: bubblewrap

def bubblewrap_argv(boundary: Boundary, root: str,
                    folder: str | None = None) -> list[str]:
    """The bwrap wrapper for one command.

    The filesystem is mounted read-only and the paths the boundary names are
    re-bound writable on top. Network is a namespace: present or absent.

    `--chdir` is not optional. bwrap starts the child in `/` regardless of
    the parent's working directory, so without it a command writing to a
    relative path writes somewhere else entirely, the boundary looked
    airtight while the allowed write silently failed.

    A boundary that limits reads starts from an empty filesystem instead, and
    adds what may be read. What is not there cannot be opened, by any name.
    """
    # No `--tmpfs /tmp`. Giving the child a private /tmp is tempting, but it
    # masks whatever is really there: including, on a build machine, the
    # directory the script itself is running in. The read-only bind of / is
    # stricter anyway: /tmp is writable only if the boundary names it.
    start = folder or root
    argv = ["bwrap"]
    if boundary.limits_reads:
        start = os.path.realpath(start)
        # Another process's root is a way back to the real filesystem, so the
        # child sees no process but its own.
        argv += ["--unshare-pid"]
        for path in _readable_paths(boundary, root):
            argv += ["--ro-bind", path, path]
    else:
        argv += ["--ro-bind", "/", "/"]
    argv += ["--dev", "/dev", "--proc", "/proc"]
    for pattern in boundary.writes + boundary.deletes:
        base = _writable_root(pattern, root)
        if base and _is_itself(base):
            argv += ["--bind", base, base]
    if boundary.limits_reads:
        # A folder to start in, which may hold nothing that can be read, and
        # then no writing to the empty filesystem all this was added to: a
        # write that vanishes afterwards is worse than one that is refused.
        argv += ["--dir", start, "--remount-ro", "/"]
    argv += ["--chdir", start]
    if not boundary.network:
        argv.append("--unshare-net")
    argv.append("--die-with-parent")
    return argv


def _is_itself(path: str) -> bool:
    """Whether a path exists and still leads where it did when resolved."""
    return os.path.exists(path) and os.path.realpath(path) == path


def _readable_paths(boundary: Boundary, root: str) -> list[str]:
    """Everything that exists and may be read, outermost first.

    A pattern is matched here and now, against files, because bwrap binds
    paths and knows no patterns. Binding the folder a pattern starts in would
    let `~/*.txt` stand for the whole home folder. A match that is a link is
    left out unless what it leads to is allowed as well.
    """
    found = {p for p in SYSTEM_READS[BACKEND_LINUX] if os.path.exists(p)}
    found.update(_program_files(boundary))
    for pattern in boundary.reads:
        absolute = _anchor(pattern, root)
        if absolute.endswith("/*"):
            absolute = absolute[:-2] or "/"
        if not any(ch in absolute for ch in "*?["):
            matches = [absolute]
        else:
            matches = glob.glob(absolute, include_hidden=True)
        if len(matches) > MOST_MATCHES:
            raise SandboxError(
                f"the boundary's {pattern!r} matches {len(matches)} files, "
                f"too many to allow one at a time",
                hint="name the folder they are in instead")
        found.update(m for m in matches if _is_itself(m))
    # What is inside something already listed comes with it. Saying it twice
    # is not only untidy: bwrap will not mount over /bin/sh, which is a link.
    listed: dict[str, None] = {}
    for path in sorted(found, key=lambda p: (p.count("/"), p)):
        inside = path
        while inside not in listed and inside != "/":
            inside = os.path.dirname(inside)
        if inside not in listed:
            listed[path] = None
    return list(listed)


def _writable_root(pattern: str, root: str) -> str | None:
    """The deepest directory a glob is rooted at, since bwrap binds paths."""
    head = _anchor(pattern, root)
    while any(ch in head for ch in "*?[") and head not in ("/", ""):
        head = os.path.dirname(head)
    return head or None


# ---------------------------------------------------------------- the guard

class Sandbox:
    """Holds a boundary, and wraps the commands a script runs."""

    def __init__(self, boundary: Boundary, root: str,
                 backend: str | None = None) -> None:
        self.hold(boundary, root, backend or require_backend())

        if not boundary.network and not network_isolation_works(self.backend):
            raise SandboxError(
                "this machine will not let frost cut off network access",
                hint="bubblewrap has to enter a new network namespace and "
                     "bring up loopback inside it; here that is refused, and "
                     "bwrap exits before running anything. Restricted "
                     "unprivileged user namespaces are the usual reason. Add "
                     "`sandbox may reach the network` if the script is "
                     "allowed to use it, or run somewhere namespaces are "
                     "permitted, frost will not hold part of a boundary and "
                     "call it the boundary.")

        if boundary.limits_reads and not read_limits_work(self.backend):
            raise SandboxError(
                "this machine will not let frost limit what programs read",
                hint="bubblewrap has to give each program its own process "
                     "namespace and /proc, and here that is refused, which "
                     "is usual inside a container. Run somewhere it is "
                     "permitted, or say `sandbox may read \"*\"` if programs "
                     "may read everything this user can.")

        for pattern in boundary.reads + boundary.writes + boundary.deletes:
            _anchor(pattern, self.root)      # before anything can move it

    def hold(self, boundary: Boundary, root: str, backend: str) -> None:
        self.boundary = boundary
        self.root = os.path.realpath(root)
        self.backend = backend
        # One for each folder a command has started in.
        self._profiles: dict[str | None, str] = {}
        atexit.register(self.close)

    def close(self) -> None:
        for path in self._profiles.values():
            if os.path.exists(path):
                os.unlink(path)
        self._profiles.clear()

    # -- children

    def wrap(self, argv: list[str], folder: str | None = None) -> list[str]:
        """The command line that runs `argv` inside the boundary.

        `folder` is where the command should start, which some backends have
        to be told explicitly.
        """
        program = argv[0] if argv else ""
        if not self.boundary.allows_program(os.path.basename(program)) \
                and not self.boundary.allows_program(program):
            raise SandboxError(
                f"the sandbox does not allow running {program!r}",
                hint=f"the boundary allows: {self.boundary.describe()}")

        if self.backend == BACKEND_MACOS:
            if folder not in self._profiles:
                handle, path = tempfile.mkstemp(suffix=".sb", prefix="frost-")
                with os.fdopen(handle, "w") as fh:
                    fh.write(macos_profile(self.boundary, self.root, folder))
                self._profiles[folder] = path
            return ["sandbox-exec", "-f", self._profiles[folder], *argv]

        if self.backend == BACKEND_LINUX:
            return bubblewrap_argv(self.boundary, self.root,
                                   folder) + list(argv)

        raise SandboxError("no sandbox backend")     # pragma: no cover

    # -- frost's own operations
    #
    # These are enforced by the interpreter rather than by the kernel, which
    # is a weaker claim and is documented as one. They exist because `put X
    # into file (path)` never becomes a child process, so the OS never sees
    # it, and leaving that unguarded would be a hole exactly where the static
    # analyser already admitted it could not see.

    # Both sides are resolved first, exactly as the kernel would. Compared as
    # written, `build/../../key.txt` matched `/work/build/*` and was read, and
    # `build/notes.txt` did not match `build/*` and was refused.

    def _allows(self, path: str, patterns: list[str]) -> bool:
        return any(_is_everything(p)
                   or fnmatch.fnmatchcase(path, _anchor(p, self.root))
                   for p in patterns)

    def check_read(self, path: str, line: int | None) -> None:
        if not self._allows(os.path.realpath(path), self.boundary.reads):
            raise SandboxError(
                f"the sandbox does not allow reading {path!r}",
                hint=f"the boundary allows: {self.boundary.describe()}")

    def check_write(self, path: str, line: int | None) -> None:
        if not self._allows(os.path.realpath(path), self.boundary.writes):
            raise SandboxError(
                f"the sandbox does not allow writing {path!r}",
                hint=f"the boundary allows: {self.boundary.describe()}")

    def check_delete(self, path: str, line: int | None) -> None:
        # The folder is resolved and the name is not: deleting a link removes
        # the link, wherever it leads.
        folder, name = os.path.split(path)
        if not self._allows(os.path.join(os.path.realpath(folder), name),
                            self.boundary.deletes):
            raise SandboxError(
                f"the sandbox does not allow deleting {path!r}",
                hint=f"the boundary allows: {self.boundary.describe()}")


def self_test(backend: Any = None,
              limit_reads: bool = True) -> tuple[bool, str]:
    """Prove the backend actually confines, right now, on this machine.

    Two controls, because one is worthless. A **negative** control, a write
    outside the boundary must be refused, and a **positive** control, a
    write inside it must succeed. The same pair again for reading, unless the
    boundary being tested for does not limit it.

    The negative control alone cannot tell confinement from collapse. A
    sandbox that fails to start blocks the forbidden write too, and then
    reports itself healthy; that is exactly how a Linux backend passed this
    check while every command it wrapped was dying before it ran. An absence
    is only evidence if something was there to be absent.
    """
    backend = backend or detect_backend()
    if backend == BACKEND_NONE:
        return False, "no backend"

    with tempfile.TemporaryDirectory() as raw:
        # Not the path tempfile handed back: on macOS that is under /var,
        # which is a symlink, and the profile would name something the kernel
        # never sees.
        scratch = os.path.realpath(raw)
        boundary = Boundary()
        boundary.declared = True
        boundary.programs = ["sh", "/bin/sh"]
        boundary.reads = ([os.path.join(scratch, "readable.txt")]
                          if limit_reads else ["*"])
        boundary.writes = [os.path.join(scratch, "allowed", "*")]
        # The namespace is a separate question with its own probe. Asking for
        # it here would let a loopback failure masquerade as a verdict about
        # the filesystem.
        boundary.network = True
        os.makedirs(os.path.join(scratch, "allowed"), exist_ok=True)
        forbidden = os.path.join(scratch, "forbidden.txt")
        permitted = os.path.join(scratch, "allowed", "ok.txt")
        for name in ("readable", "unreadable"):
            with open(os.path.join(scratch, name + ".txt"), "w") as fh:
                fh.write(name + "\n")

        try:
            # Not `Sandbox(...)`, which asks this very question first.
            sandbox = Sandbox.__new__(Sandbox)
            sandbox.hold(boundary, scratch, backend)
            argv = sandbox.wrap(
                ["/bin/sh", "-c", f"echo x > {forbidden} 2>/dev/null; "
                                  f"echo y > {permitted} 2>/dev/null; "
                                  f"cat {scratch}/readable.txt "
                                  f"{scratch}/unreadable.txt 2>/dev/null"],
                folder=scratch)
            done = subprocess.run(argv, capture_output=True, timeout=30)
            sandbox.close()
        except (SandboxError, OSError, subprocess.SubprocessError) as e:
            return False, str(e)

        if os.path.exists(forbidden):
            return False, "the backend did not block a write outside the "\
                          "boundary"
        if not os.path.exists(permitted):
            noise = (done.stderr or b"").decode("utf-8", "replace").strip()
            return False, ("the backend blocked a write the boundary allows, "
                           "so it is not confining. It is failing"
                           + (f": {noise}" if noise else ""))
        seen = (done.stdout or b"").decode("utf-8", "replace").split()
        if "readable" not in seen:
            return False, ("the backend blocked a read the boundary allows, "
                           "so it is not confining. It is failing")
        if limit_reads and "unreadable" in seen:
            return False, "the backend did not block a read outside the "\
                          "boundary"
    return True, describe_backend(backend)
