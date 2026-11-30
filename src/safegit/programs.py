"""Looking at a program before an agent runs it (policy ``opaque_programs: inspect``).

``python tool.py`` and ``python -c "<the same text>"`` run the same code, yet
only the second one shows it.  With ``inspect`` SafeGit reads the named file and
judges its text like the inline form: it is searched for git commands it would
run and for guarded paths.  Shell scripts are not cleared this way.

This is visibility, not isolation.  Imports, generated code and data are not
followed, so a cleared program is *not proven safe*; use an operating-system
sandbox for that.  Everything that cannot be read stays unknown and escalates
as before.
"""

from __future__ import annotations

import dataclasses
import os

from . import shellparse, shellscope

MAX_PROGRAM_BYTES = 512_000
MAX_PROGRAMS = 8
MAX_INSPECT_SECONDS = 1.0

LIMITATION = "PROGRAM_SOURCE_INSPECTED_NOT_PROVEN_SAFE"

_PYTHON = frozenset({"python", "python3", "python.exe", "python3.exe", "py"})
_NODE = frozenset({"node", "node.exe"})

# Options that neither load code nor take a value.
_PLAIN_OPTIONS = {
    "python": frozenset("-B -E -I -O -OO -P -s -S -u -v -q -b -bb -x".split()),
    "node": frozenset(
        "--test --check -c --no-warnings --enable-source-maps --expose-gc --trace-warnings"
        " --experimental-strip-types --experimental-test-coverage --use-strict".split()
    ),
}
_VALUE_OPTIONS = {
    "python": frozenset({"-W", "-X"}),
    "node": frozenset({"--test-name-pattern", "--test-reporter", "--max-old-space-size"}),
}
# "python -m X" for tools that SafeGit does not guard when called directly.
# Installers and modules that run another file are deliberately absent.
TOOL_MODULES = frozenset({"pytest", "unittest"})


@dataclasses.dataclass(frozen=True)
class Program:
    """Source text of one program a command runs."""

    text: str
    path: str


def locate(
    command: shellparse.ParsedCommand,
    parsed: shellparse.ParseResult,
    directory: str,
) -> list[Program] | None:
    """Every Python or Node text ``command`` runs, None when it cannot be seen.

    Called for plain text only: there are no variables, substitutions or
    sub-shells, and every command of the string is in ``parsed.commands``.
    """
    directories = [directory]
    if not _nothing_else_runs(parsed, command):
        return None
    head = shellparse.basename(command.argv[0])
    family = "python" if head in _PYTHON else "node" if head in _NODE else ""
    if not family:
        return None
    argv, dynamic = command.argv, command.dynamic
    index = 1
    testing = False
    while index < len(argv):
        token = argv[index]
        if index < len(dynamic) and dynamic[index]:
            return None
        if token in _VALUE_OPTIONS[family]:
            index += 2
            continue
        if token.partition("=")[0] in _VALUE_OPTIONS[family] and "=" in token:
            index += 1
            continue
        if token in _PLAIN_OPTIONS[family]:
            testing = testing or token == "--test"
            index += 1
            continue
        break
    operands = list(argv[index:])
    if any("git" in word.lower() for word in operands):
        return None
    if family == "python" and operands and operands[0] == "-m":
        return _module(operands[1:], directories)
    if testing:
        if any(word.startswith("-") for word in operands):
            return None
        files = operands
        if any(char in word for word in files for char in "*?"):
            files = []
        return _read_all(files, directories) if files else []
    if not operands or operands[0].startswith("-"):
        return None
    return _read_all(operands[:1], directories)


def _module(
    words: list[str],
    directories: list[str],
) -> list[Program] | None:
    if not words or not all(part.isidentifier() for part in words[0].split(".")):
        return None
    name = words[0]
    relative = name.replace(".", "/")
    top = name.split(".")[0]
    for directory in directories:
        # The current directory comes first on sys.path: a local "pytest.py"
        # is what "python -m pytest" would run there.
        if shellscope.is_remote_path(directory):
            return None
        for candidate in (relative + ".py", relative + "/__main__.py"):
            if os.path.isfile(os.path.join(directory, candidate)):
                return _read_all([candidate], directories)
        if os.path.exists(os.path.join(directory, top)) or os.path.exists(
            os.path.join(directory, top + ".py")
        ):
            return None
    return [] if directories and name in TOOL_MODULES else None


def _read_all(
    names: list[str],
    directories: list[str],
) -> list[Program] | None:
    if len(names) > MAX_PROGRAMS:
        return None
    found: list[Program] = []
    for name in names:
        native = shellscope.native_path(os.path.expanduser(name))
        path = native if os.path.isabs(native) else os.path.join(directories[0], native)
        text = read_program(path)
        if text is None:
            return None
        found.append(Program(text, path))
    return found


# What a run may be combined with: entering a directory and shortening output.
_FILTERS = frozenset({"head", "tail", "wc", "grep"})


def _nothing_else_runs(
    parsed: shellparse.ParseResult, command: shellparse.ParsedCommand
) -> bool:
    """True when the string only enters directories, runs and filters output."""
    seen = False
    for other in parsed.commands:
        if other.outputs or other.heredocs:
            return False
        if other is command:
            if seen:
                return False
            seen = True
        elif other.argv[0] == "cd":
            if seen:
                return False
        elif not seen or other.argv[0] not in _FILTERS or other.pipeline != command.pipeline:
            return False
    return len(parsed.opaque) == 1


def read_program(path: str) -> str | None:
    """Text of a regular local file, or None."""
    if shellscope.is_remote_path(path):
        return None
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_PROGRAM_BYTES:
            return None
        with open(path, "rb") as handle:
            data = handle.read(MAX_PROGRAM_BYTES + 1)
    except (OSError, ValueError):
        return None
    if len(data) > MAX_PROGRAM_BYTES or b"\0" in data:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
