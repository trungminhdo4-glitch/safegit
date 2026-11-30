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
    " basedpyright pylint isort tokenize ast this".split()
)
# Git subcommands after which a file may no longer be the one that was read.
_CONTENT_CHANGERS = frozenset(
    "apply am checkout cherry-pick clone merge pull rebase reset restore revert stash switch"
    " submodule worktree mv rm init".split()
)
_FETCHERS = frozenset(
    "curl wget tar unzip 7z scp rsync expand-archive invoke-webrequest iwr gh patch".split()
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
    directories: list[str],
) -> list[Program] | None:
    """Every program text ``command`` runs, or None when it cannot be seen."""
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
    redirected = any(word.startswith("<") for word in operands) or "<" in _bare(command.raw)
    operands = _without_redirections(operands)
    if command.heredocs and (not operands or operands[0] == "-"):
        return [Program(kind, body, "") for body in command.heredocs]
    if family == "python" and operands and operands[0] == "-m":
        return _module(operands[1:], parsed, command, directories)
    if testing:
        files = [word for word in operands if not word.startswith("-")]
        if any(char in word for word in files for char in "*?"):
            files = []
        return _read_all(files, kind, parsed, command, directories) if files else []
    if not operands or operands[0].startswith("-"):
        return None
    if redirected and operands[0].startswith("<"):
        return None
    return _read_all(operands[:1], kind, parsed, command, directories)


_LOADER_VARIABLES = frozenset(
    {"PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV"}
)


def _bare(raw: str) -> str:
    return raw.replace("<<", "")


def _without_redirections(words: list[str]) -> list[str]:
    kept: list[str] = []
    skip = False
    for word in words:
        if skip:
            skip = False
            continue
        stripped = word.lstrip("0123456789&")
        if stripped.startswith(">"):
            skip = stripped in (">", ">>", ">|")
            continue
        if stripped.startswith("<<"):
            skip = stripped in ("<<", "<<-", "<<<")
            continue
        kept.append(word)
    return kept


def _module(
    words: list[str],
    parsed: shellparse.ParseResult,
    command: shellparse.ParsedCommand,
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
                return _read_all([candidate], KIND_CODE, parsed, command, directories)
        if os.path.exists(os.path.join(directory, top)) or os.path.exists(
            os.path.join(directory, top + ".py")
        ):
            return None
    return [] if directories and name in TOOL_MODULES else None


def _read_all(
    names: list[str],
    kind: str,
    parsed: shellparse.ParseResult,
    command: shellparse.ParsedCommand,
    directories: list[str],
) -> list[Program] | None:
    if len(names) > MAX_PROGRAMS or not directories:
        return None
    programs: list[Program] = []
    for name in names:
        written = _written_here(name, parsed, command)
        if written is None:
            return None
        if written:
            programs.append(Program(kind, written[0], name))
            continue
        native = shellscope.native_path(os.path.expanduser(name))
        for directory in directories:
            path = native if os.path.isabs(native) else os.path.join(directory, native)
            text = read_program(path)
            if text is None:
                return None
            programs.append(Program(kind, text, path))
            if os.path.isabs(native):
                break
    return programs


def _written_here(
    name: str, parsed: shellparse.ParseResult, command: shellparse.ParsedCommand
) -> list[str] | None:
    """Text the same command string writes to ``name``.

    ``[]``: nothing before touches the file.  ``None``: something may have
    changed it in a way that is not visible.
    """
    target = os.path.basename(name.replace("\\", "/")).lower()
    for other in parsed.commands:
        if other is command:
            break
        program = shellparse.basename(other.argv[0])
        if program in _FETCHERS:
            return None
        if gitop.is_git_program(other.argv[0]) and any(
            word in _CONTENT_CHANGERS for word in other.argv[1:]
        ):
            return None
        targets = shellscope.redirect_targets(other.raw)
        if any("$" in item or "`" in item for item in targets):
            return None
        names = [os.path.basename(item.replace("\\", "/")).lower() for item in targets]
        if target in names:
            same = len(targets) == 1 and targets[0] == name and other.steps == command.steps
            if program == "cat" and len(other.heredocs) == 1 and same and ">>" not in other.raw:
                return list(other.heredocs)
            return None
        mentioned = [os.path.basename(word.replace("\\", "/")).lower() for word in other.argv[1:]]
        if target in mentioned and program in _REWRITERS:
            return None
        if any(char in word for word in other.argv[1:] for char in "*?") and program in _REWRITERS:
            return None
    return []


_REWRITERS = frozenset(
    "sed cp mv tee install ln rename dd truncate touch copy-item move-item rename-item"
    " set-content add-content out-file new-item perl awk".split()
)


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
