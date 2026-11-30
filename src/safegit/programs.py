"""Looking at a program before an agent runs it (policy ``opaque_programs: inspect``).

``python tool.py`` and ``python -c "<the same text>"`` run the same code, yet
only the second one shows it.  With ``inspect`` SafeGit reads the named file and
judges its text exactly like the inline form: shell scripts are parsed, program
text is searched for git commands it would run and for guarded paths.

This is visibility, not isolation.  Imports, generated code and data are not
followed, so a cleared program is *not proven safe*; use an operating-system
sandbox for that.  Everything that cannot be read stays unknown and escalates
as before.
"""

from __future__ import annotations

import dataclasses
import os

from . import gitop, shellparse, shellscope

MAX_PROGRAM_BYTES = 512_000
MAX_PROGRAMS = 8
MAX_INSPECT_SECONDS = 1.0

LIMITATION = "PROGRAM_SOURCE_INSPECTED_NOT_PROVEN_SAFE"

KIND_SHELL = "shell"
KIND_CODE = "code"
KIND_MODULE = "module"

_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
_PYTHON = frozenset({"python", "python3", "python.exe", "python3.exe", "py"})
_NODE = frozenset({"node", "node.exe"})

# Options that neither load code nor take a value.
_PLAIN_OPTIONS = {
    "python": frozenset("-B -E -I -O -OO -P -s -S -u -v -q -b -bb -x".split()),
    "node": frozenset(
        "--test --check -c --no-warnings --enable-source-maps --expose-gc --trace-warnings"
        " --experimental-strip-types --experimental-test-coverage --use-strict".split()
    ),
    "shell": frozenset("-e -u -x -v -eu -ex -eux -euo -l -le".split()),
}
_VALUE_OPTIONS = {
    "python": frozenset({"-W", "-X"}),
    "node": frozenset({"--test-name-pattern", "--test-reporter", "--max-old-space-size"}),
    "shell": frozenset({"-o"}),
}
# "python -m X" for tools that SafeGit does not guard when called directly.
# Installers and modules that run another file are deliberately absent.
TOOL_MODULES = frozenset(
    "pytest unittest json.tool py_compile compileall mypy ruff black flake8 pyright"
    " basedpyright".split()
)
@dataclasses.dataclass(frozen=True)
class Program:
    """Source text of one program a command runs."""

    kind: str
    text: str
    path: str


def locate(
    command: shellparse.ParsedCommand,
    parsed: shellparse.ParseResult,
    directory: str,
) -> list[Program] | None:
    """Every program text ``command`` runs, or None when it cannot be seen.

    Called for plain text only: there are no variables, substitutions or
    sub-shells, and every command of the string is in ``parsed.commands``.
    """
    directories = [directory]
    if not _nothing_else_runs(parsed, command):
        return None
    head = shellparse.basename(command.argv[0])
    family = (
        "python"
        if head in _PYTHON
        else "node"
        if head in _NODE
        else "shell"
        if head in _SHELLS
        else ""
    )
    if not family or any(key.upper() in _LOADER_VARIABLES for key, _ in command.env_assignments):
        return None
    kind = KIND_SHELL if family == "shell" else KIND_CODE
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
    if any("git" in word.lower().split() for word in operands):
        return None
    if family == "python" and operands and operands[0] == "-m":
        return _module(operands[1:], directories)
    if testing:
        if any(word.startswith("-") for word in operands):
            return None
        files = operands
        if any(char in word for word in files for char in "*?"):
            files = []
        return _read_all(files, kind, directories) if files else []
    if not operands or operands[0].startswith("-"):
        return None
    return _read_all(operands[:1], kind, directories)


_LOADER_VARIABLES = frozenset(
    {"PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV"}
)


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
                return _read_all([candidate], KIND_CODE, directories)
        if os.path.exists(os.path.join(directory, top)) or os.path.exists(
            os.path.join(directory, top + ".py")
        ):
            return None
    return [] if directories and name in TOOL_MODULES else None


def _read_all(
    names: list[str],
    kind: str,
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
        found.append(Program(kind, text, path))
    return found


# Programs that neither write files nor run anything: what they are combined
# with is still the file that was read.
_BYSTANDERS = frozenset(
    "cd echo ls cat grep rg head tail wc sort uniq cut tr pwd true false sleep date printf"
    " select-object select-string measure-object out-null out-string get-content get-childitem"
    " write-output write-host where select format-table ft".split()
)
_BYSTANDER_GIT = frozenset("status log diff show rev-parse ls-files".split())


def _nothing_else_runs(
    parsed: shellparse.ParseResult, command: shellparse.ParsedCommand
) -> bool:
    """True when no other command of the string could change what is run."""
    for other in parsed.commands:
        if other.outputs:
            names = {os.path.basename(item.replace("\\", "/")).lower() for item in other.outputs}
            if any(
                os.path.basename(word.replace("\\", "/")).lower() in names
                for word in command.argv[1:]
            ):
                return False
        if other is command or other in parsed.opaque:
            continue
        program = shellparse.basename(other.argv[0])
        if gitop.is_git_program(other.argv[0]):
            if len(other.argv) < 2 or other.argv[1] not in _BYSTANDER_GIT:
                return False
        elif program not in _BYSTANDERS:
            return False
    return len(parsed.opaque) == 1 or parsed.opaque[0] is command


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
