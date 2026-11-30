"""A small shell grammar that is recognised positively and understood exactly.

A guard that only approximates a shell must not *remove* findings on the
strength of what it thinks it understood: every construct it does not know
would become a hole.  So there are two ways to look at a command:

* Any text: the conservative parser (:mod:`safegit.shellparse`) judges it as
  written, and what :mod:`safegit.scopeparse` understands only adds findings.
* Text inside this grammar: nothing in it is approximate, so the exact reading
  may also be milder than the conservative one.

The grammar has simple commands joined by ``&&``, ``||``, ``;``, ``|`` and
newlines; words of ordinary characters, ``'...'`` and ``"..."`` without
expansions; a few output redirections; and quoted here-documents read by
programs that only copy their input.  There are no variables, substitutions,
blocks, loops, functions, background jobs or escapes.
"""

from __future__ import annotations

import dataclasses
import re

from . import shellparse

MAX_PLAIN_CHARS = 20_000
MAX_PLAIN_COMMANDS = 40

_WORD_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:@%+=,~^-"
)
_GLOB_CHARS = frozenset("*?[]")

# Words that start or change shell structure or shell state in some dialect.
# Everything here makes a text not plain; that is never a loss of safety.
_SHELL_WORDS = frozenset(
    "if then else elif fi for while until do done case esac in select function time coproc"
    " ! { } [[ ]] (( )) . source eval exec trap alias unalias set shopt enable hash builtin"
    " command export declare typeset local readonly read mapfile readarray unset let getopts"
    " shift return break continue exit logout bind complete umask ulimit wait jobs fg bg kill"
    " disown suspend times caller dirs pushd popd printf-v env nohup sudo doas nice ionice setsid"
    " stdbuf xargs parallel find awk gawk mawk busybox ssh wsl su script watch start call"
    " foreach foreach-object where-object switch try catch finally throw param begin process end"
    " filter workflow class enum using trap data iex invoke-expression invoke-command icm"
    " start-process saps start-job sajb start-threadjob set-variable sv new-variable nv"
    " set-item si clear-variable remove-variable rv set-alias sal new-alias nal pop-location"
    " push-location new-psdrive ndr new-module nmo import-module ipmo add-type invoke-item ii"
    " tee-object % ? & -- function cmd cmd.exe pwsh pwsh.exe powershell powershell.exe perl ruby"
    " php deno bun expect tclsh lua osascript wine env.exe bash.exe sh.exe zsh zsh.exe dash ksh"
    " fish csh tcsh python2 ipython tox nox uv uvx pipx poetry hatch make.exe git.cmd".split()
)
# Stopping early runs fewer commands, never different ones.
_HARMLESS_SETTINGS = frozenset(
    {
        ("set", "-e"),
        ("set", "-u"),
        ("set", "-eu"),
        ("set", "-euo", "pipefail"),
        ("set", "-o", "pipefail"),
    }
)
_ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*\+?=")
_FD_DUPLICATE = re.compile(r"&[012]")
_HEREDOC = re.compile(r"<<'([A-Z][A-Z0-9_]*)'")
_NULL_TARGETS = frozenset({"/dev/null", "$null", "nul"})

# Programs that can be given a here-document: they copy or read it, nothing
# more.  ``git`` is limited to subcommands that run no program of their own.
_INERT = frozenset(
    "cat tee echo printf ls cd mkdir grep rg head tail wc sort uniq cut tr diff cmp pwd true"
    " false date sleep touch stat du df file sha256sum md5sum basename dirname jq gh".split()
)
_INERT_GIT = frozenset(
    "status add commit log diff show push fetch branch rev-parse ls-files tag switch".split()
)


@dataclasses.dataclass(frozen=True)
class PlainCommand:
    argv: tuple[str, ...]
    # Operator before this command: "", "&&", "||", ";", "|" or "\n".
    before: str
    # Output files (append or truncate); null devices are left out.
    outputs: tuple[str, ...]
    heredocs: tuple[str, ...]


def recognise(text: str, dialect: str) -> list[PlainCommand] | None:
    """The commands of a plain text, or None when it is not plain."""
    if len(text) > MAX_PLAIN_CHARS or "\0" in text:
        return None
    if dialect == shellparse.DIALECT_BASH:
        text = text.replace("\r\n", "\n")
    try:
        commands = _Scanner(text, powershell=dialect != shellparse.DIALECT_BASH).run()
    except _NotPlain:
        return None
    for command in commands:
        argv = command.argv
        # "timeout 60 bash -c ..." is a shell call as well.
        shells = [index for index, word in enumerate(argv) if word in _SHELLS]
        if shells:
            body = shell_body(argv[shells[0] :])
            if any(word.startswith("-") for word in argv[shells[0] :]) and (
                body is None or recognise(body, shellparse.DIALECT_BASH) is None
            ):
                return None
        if argv[0] in ("timeout", "gtimeout") and any(
            word.lower() in _SHELL_WORDS for word in argv[1:4]
        ):
            return None
    if any(command.heredocs for command in commands) and not all(
        _is_inert(command) for command in commands
    ):
        return None
    return commands


_SHELLS = frozenset({"bash", "sh"})
_KNOWN_SPELLINGS = frozenset(
    {"python", "python3", "python.exe", "node", "node.exe", "bash", "sh", "git", "git.exe"}
)
_SPELLING = re.compile(r"^(?:python|pythonw|pypy|py|node|nodejs|bash|sh|git)(?:[\d.-].*)?$")


def _is_odd_spelling(program: str) -> bool:
    """``python3.12``, ``git.cmd``: programs that are judged, spelled differently."""
    name = shellparse.basename(program)
    return name not in _KNOWN_SPELLINGS and bool(_SPELLING.match(name))


def shell_body(argv: list[str] | tuple[str, ...]) -> str | None:
    """The text of ``bash -c TEXT``; None for anything else."""
    if len(argv) == 3 and argv[0] in _SHELLS and argv[1] in ("-c", "-lc"):
        return argv[2]
    return None


def _is_inert(command: PlainCommand) -> bool:
    """True when the command cannot execute a file or text it is given."""
    program = command.argv[0]
    if program == "git":
        return len(command.argv) > 1 and command.argv[1] in _INERT_GIT
    if program == "gh":
        return "alias" not in command.argv and "extension" not in command.argv
    return program in _INERT


class _NotPlain(Exception):
    pass


class _Scanner:
    def __init__(self, text: str, *, powershell: bool) -> None:
        self.text = text
        self.powershell = powershell
        self.index = 0
        self.commands: list[PlainCommand] = []
        self.argv: list[str] = []
        self.outputs: list[str] = []
        self.before = ""
        # (command index, tag) of here-documents whose body has not started.
        self.waiting: list[tuple[int, str]] = []
        self.bodies: dict[int, list[str]] = {}

    def run(self) -> list[PlainCommand]:
        text = self.text
        while self.index < len(text):
            char = text[self.index]
            if char in " \t":
                self.index += 1
            elif char == "\n" or (char == "\r" and self.powershell):
                self.index += 1
                self._end("\n")
                if self.waiting:
                    self._read_bodies()
            elif text.startswith(("&&", "||"), self.index):
                operator = text[self.index : self.index + 2]
                self.index += 2
                self._end(operator)
            elif char == ";":
                if text.startswith(";;", self.index):
                    raise _NotPlain
                self.index += 1
                self._end(";")
            elif char == "|":
                if text.startswith("|&", self.index):
                    raise _NotPlain
                self.index += 1
                self._end("|")
            elif char == ">" or (
                char in "12" and text.startswith(">", self.index + 1) and self._at_word_start()
            ):
                self._redirect()
            elif char == "<":
                self._heredoc()
            elif char == "#" and self._at_word_start():
                newline = text.find(chr(10), self.index)
                self.index = len(text) if newline < 0 else newline
            else:
                self.argv.append(self._word())
        if self.waiting:
            raise _NotPlain
        self._end("")
        if self.before in ("&&", "||", "|"):
            raise _NotPlain  # dangling operator
        return [
            dataclasses.replace(command, heredocs=tuple(self.bodies.get(index, ())))
            for index, command in enumerate(self.commands)
        ]

    def _at_word_start(self) -> bool:
        return self.index == 0 or self.text[self.index - 1] in " \t\n;|&"

    def _end(self, operator: str) -> None:
        if not self.argv:
            if self.outputs or operator in ("&&", "||", "|", ";") or (
                operator == "\n" and self.before in ("&&", "||", "|")
            ):
                # "&& \n cmd" continues in bash; leave such layouts alone.
                raise _NotPlain
            if operator == "\n" and self.before == "":
                self.before = "\n" if self.commands else ""
            return
        if tuple(self.argv) in _HARMLESS_SETTINGS and not self.outputs and not self.powershell:
            if operator not in (chr(10), ";", ""):
                raise _NotPlain
            self.argv, self.before = [], operator
            return
        self._check(self.argv)
        if len(self.commands) >= MAX_PLAIN_COMMANDS:
            raise _NotPlain
        self.commands.append(
            PlainCommand(tuple(self.argv), self.before, tuple(self.outputs), ())
        )
        self.argv, self.outputs, self.before = [], [], operator

    def _check(self, argv: list[str]) -> None:
        program = argv[0]
        lowered = program.lower()
        if (
            lowered in _SHELL_WORDS
            or _ASSIGNMENT.match(program)
            or program.startswith(("-", "~", "%", "@", "+", "=", "^", ",", ":"))
            or any(char in _GLOB_CHARS for char in program)
            or not program
            or _is_odd_spelling(program)
        ):
            raise _NotPlain
        if self.powershell and any(word.startswith("@") for word in argv):
            raise _NotPlain  # splatting

    def _word(self) -> str:
        text = self.text
        out: list[str] = []
        quoted = False
        while self.index < len(text):
            char = text[self.index]
            if char in _WORD_CHARS or char in _GLOB_CHARS:
                if char == "~" and out:
                    raise _NotPlain
                out.append(char)
                self.index += 1
            elif char == "\\" and self.powershell:
                out.append(char)
                self.index += 1
            elif char == "'":
                end = text.find("'", self.index + 1)
                if end < 0:
                    raise _NotPlain
                out.append(text[self.index + 1 : end])
                quoted = True
                self.index = end + 1
            elif char == '"':
                end = text.find('"', self.index + 1)
                body = text[self.index + 1 : end]
                forbidden = "$`" if self.powershell else "$`\\!"
                if end < 0 or any(mark in body for mark in forbidden):
                    raise _NotPlain
                out.append(body)
                quoted = True
                self.index = end + 1
            else:
                break
            if self.powershell and quoted and self.index < len(text) and text[self.index] in "'\"":
                raise _NotPlain  # '' and "" inside a string are escapes there
        if out and out[0] == "~" and len(out) > 1 and out[1] != "/":
            raise _NotPlain  # ~user, ~+, ~-
        if not out or (self.index < len(text) and text[self.index] not in " \t\r\n;|&<>"):
            raise _NotPlain
        if self.index < len(text) and text[self.index] in "&" and not text.startswith(
            "&&", self.index
        ):
            raise _NotPlain
        if self.index < len(text) and text[self.index] in "<>":
            raise _NotPlain  # a file descriptor or a glued redirection
        return "".join(out)

    def _redirect(self) -> None:
        text = self.text
        if text[self.index] in "12":
            self.index += 1
        self.index += 1
        if text.startswith(">", self.index):
            self.index += 1
        duplicate = _FD_DUPLICATE.match(text, self.index)
        if duplicate:
            self.index = duplicate.end()
            if self.index < len(text) and text[self.index] not in " \t\n\r;|":
                raise _NotPlain
            return
        while self.index < len(text) and text[self.index] in " \t":
            self.index += 1
        if text.startswith("$null", self.index) and self.powershell:
            self.index += 5
            if self.index < len(text) and text[self.index] not in " \t\n\r;|":
                raise _NotPlain
            return
        if not self.argv or self.index >= len(text):
            raise _NotPlain
        target = self._word()
        if any(char in _GLOB_CHARS for char in target):
            raise _NotPlain
        if target.lower() not in _NULL_TARGETS:
            self.outputs.append(target)

    def _heredoc(self) -> None:
        match = None if self.powershell else _HEREDOC.match(self.text, self.index)
        if match is None or not self.argv or self.waiting:
            raise _NotPlain
        self.index = match.end()
        if self.index < len(self.text) and self.text[self.index] not in " \t\n;|&>":
            raise _NotPlain
        self.waiting.append((len(self.commands), match.group(1)))

    def _read_bodies(self) -> None:
        for command, tag in self.waiting:
            lines: list[str] = []
            while True:
                if self.index >= len(self.text):
                    raise _NotPlain
                end = self.text.find("\n", self.index)
                end = len(self.text) if end < 0 else end
                line = self.text[self.index : end]
                self.index = min(end + 1, len(self.text))
                if line == tag:
                    break
                lines.append(line)
            self.bodies.setdefault(command, []).append("\n".join(lines))
        self.waiting = []
