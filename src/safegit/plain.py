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
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:@%+=,^-"
)
_GLOB_CHARS = frozenset("*?[]")

# Programs a plain text may name, as a bare word.  An allow-list: a word that
# is not known could be a builtin, an alias, a shell under another name or a
# program that runs its operands.
_PROGRAMS = frozenset(
    "cd git echo printf ls cat grep rg head tail wc pwd true false mkdir sleep date"
    " node python python3 npm pnpm yarn pytest go cargo make tsc eslint ruff mypy gh sed".split()
)
# Of these, the ones that only read and print.
READERS = frozenset(
    "cd echo printf ls cat grep rg head tail wc pwd true false sleep date".split()
)
# Programs that may read a here-document, and git only to commit.
_HEREDOC_READERS = frozenset({"cat"})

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
_FD_DUPLICATE = re.compile(r"&[012]")
_HEREDOC = re.compile(r"<<'([A-Z][A-Z0-9_]*)'")
_NULL_TARGET = "/dev/null"


@dataclasses.dataclass(frozen=True)
class PlainCommand:
    argv: tuple[str, ...]
    # Operator before this command: "", "&&", "||", ";", "|" or "\n".
    before: str
    # Output files (append or truncate); null devices are left out.
    outputs: tuple[str, ...]
    heredocs: tuple[str, ...]


def recognise(text: str, dialect: str) -> list[PlainCommand] | None:
    """The commands of a plain text, or None when it is not plain.

    PowerShell is never plain: its quoting, parameter binding and module-qualified
    names need a grammar of their own.
    """
    if dialect != shellparse.DIALECT_BASH or len(text) > MAX_PLAIN_CHARS:
        return None
    if not text.isascii() or any(ord(char) < 32 and char not in "\n\t" for char in text):
        return None
    try:
        commands = _Scanner(text).run()
    except _NotPlain:
        return None
    for index, command in enumerate(commands):
        piped = command.before == "|" or (
            index + 1 < len(commands) and commands[index + 1].before == "|"
        )
        if command.argv[0] == "cd" and (
            piped
            or command.outputs
            or len(command.argv) != 2
            or command.argv[1].startswith("-")
            or not command.argv[1]
            or any(char in _GLOB_CHARS for char in command.argv[1])
        ):
            return None
        if command.heredocs and not (
            command.argv[0] in _HEREDOC_READERS
            or (command.argv[0] == "git" and "commit" in command.argv[1:2])
        ):
            return None
    if any(command.heredocs for command in commands) and not all(
        command.argv[0] in READERS or command.argv[0] == "git" for command in commands
    ):
        # The text might be a file that one of the others then runs.
        return None
    return commands


class _NotPlain(Exception):
    pass


class _Scanner:
    def __init__(self, text: str) -> None:
        self.text = text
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
            elif char == "\n":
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
        if tuple(self.argv) in _HARMLESS_SETTINGS and not self.outputs:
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
        if argv[0] not in _PROGRAMS:
            raise _NotPlain

    def _word(self) -> str:
        text = self.text
        out: list[str] = []
        while self.index < len(text):
            char = text[self.index]
            if char in _WORD_CHARS or char in _GLOB_CHARS:
                out.append(char)
                self.index += 1
            elif char == "'":
                end = text.find("'", self.index + 1)
                if end < 0:
                    raise _NotPlain
                out.append(text[self.index + 1 : end])
                self.index = end + 1
            elif char == '"':
                end = text.find('"', self.index + 1)
                body = text[self.index + 1 : end]
                if end < 0 or any(mark in body for mark in "$`\\!"):
                    raise _NotPlain
                out.append(body)
                self.index = end + 1
            else:
                break
        if not out or (self.index < len(text) and text[self.index] not in " \t\n;|&"):
            raise _NotPlain
        if text.startswith("&", self.index) and not text.startswith("&&", self.index):
            raise _NotPlain
        word = "".join(out)
        if "~" in word:
            raise _NotPlain  # home directory or a literal tilde, depending on quotes
        return word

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
        if not self.argv or self.index >= len(text):
            raise _NotPlain
        target = self._word()
        if any(char in _GLOB_CHARS for char in target):
            raise _NotPlain
        if target != _NULL_TARGET:
            self.outputs.append(target)

    def _heredoc(self) -> None:
        match = _HEREDOC.match(self.text, self.index)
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
