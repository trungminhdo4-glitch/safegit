"""Where a command runs, what its variables hold, and which text is only data.

:mod:`safegit.shellparse` finds the commands in a string.  This module answers
the questions that decide *which repository* those commands act on and whether
a piece of text is executed at all:

* directory changes (``cd``, ``pushd``, ``Set-Location``) before a command,
* variables assigned a literal earlier in the same string,
* here-documents, which are data unless something executes them,
* brackets and backticks that run as commands of their own.

Every answer is an over-approximation.  A directory that cannot be determined
is reported as unknown, never assumed to be the current one.
"""

from __future__ import annotations

import contextlib
import contextvars
import dataclasses
import os
import re
import time
from collections.abc import Iterable, Iterator


class ClassificationTimeout(Exception):
    """Reading a command took longer than a decision may take."""


_DEADLINE: contextvars.ContextVar[float] = contextvars.ContextVar(
    "safegit_classification_deadline", default=0.0
)
MAX_CLASSIFICATION_SECONDS = 2.5


@contextlib.contextmanager
def classification_deadline(seconds: float = MAX_CLASSIFICATION_SECONDS) -> Iterator[None]:
    """Bound everything that reads command text, whatever the text looks like."""
    if _DEADLINE.get():
        yield
        return
    _DEADLINE.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _DEADLINE.set(0.0)


def extend_deadline(seconds: float) -> None:
    """Time spent waiting for git has its own budget and does not count here."""
    deadline = _DEADLINE.get()
    if deadline:
        _DEADLINE.set(deadline + seconds)


def check_deadline(step: int) -> None:
    """Raise when the time is up; ``step`` lets hot loops ask rarely."""
    if step & 255:
        return
    deadline = _DEADLINE.get()
    if deadline and time.monotonic() > deadline:
        raise ClassificationTimeout


# How a directory change takes effect for the commands after it.
STEP_SURE = "sure"  # "cd x && git ...": not reached unless the cd worked
STEP_MAYBE = "maybe"  # it may have failed, or never have been reached
STEP_UNKNOWN = "unknown"  # target only known at run time

MAX_DIRECTORIES = 8

# (kind, target)
Step = tuple[str, str]

_CD_PROGRAMS = frozenset({"cd", "chdir", "pushd", "set-location", "sl", "push-location"})
_POP_PROGRAMS = frozenset({"popd", "pop-location"})
_CD_VALUE_PARAMETERS = frozenset({"-path", "-literalpath"})
_LOOP_KEYWORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!"})


def directory_step(
    argv: list[str], dynamic: list[bool], *, kind: str, program: str
) -> Step | None:
    """The directory change a command performs, or None."""
    program = re.split(r"[<>]", program, maxsplit=1)[0]
    if program in _POP_PROGRAMS:
        return (STEP_UNKNOWN, "")
    if program not in _CD_PROGRAMS:
        return None
    target: str | None = None
    target_dynamic = False
    index = 1
    while index < len(argv):
        token = argv[index]
        lowered = token.lower()
        if lowered in _CD_VALUE_PARAMETERS:
            index += 1
            continue
        if re.match(r"^\d*[<>]", token):
            # Redirection, not a target; a detached target word follows "2>".
            index += 2 if re.match(r"^\d*[<>]+&?$", token) else 1
            continue
        if token == "--" or (token.startswith("-") and len(token) > 1 and token != "-"):
            index += 1
            continue
        if lowered == "/d" and index + 1 < len(argv):
            index += 1
            continue
        target = token
        target_dynamic = dynamic[index] if index < len(dynamic) else True
        break
    if target is None:
        # "pushd" without a target swaps the directory stack.
        return (STEP_UNKNOWN, "") if program != "cd" else (kind, "~")
    if target_dynamic or target in ("-", "+") or re.match(r"^[-+]\d*$", target):
        return (STEP_UNKNOWN, "")
    special = "*?[{" if os.name == "nt" else "*?[{\\"
    if any(char in target for char in special):
        return (STEP_UNKNOWN, "")
    return (kind, target)


def loosen(steps: Iterable[Step]) -> list[Step]:
    """Steps that may or may not have happened."""
    return [
        (kind, target) if kind == STEP_UNKNOWN else (STEP_MAYBE, target) for kind, target in steps
    ]


def native_path(path: str) -> str:
    """Translate the Git Bash spelling of a Windows path (``/c/x`` -> ``C:/x``)."""
    if os.name != "nt":
        return path
    match = re.match(r"^/([A-Za-z])(?:/|$)", path)
    if match and not os.path.isdir("/" + match.group(1)):
        return match.group(1).upper() + ":/" + path[3:]
    if path == "/tmp" or path.startswith("/tmp/"):
        temp = os.environ.get("TEMP") or os.environ.get("TMP")
        if temp and not os.path.isdir("/tmp"):
            return temp + path[4:]
    return path


_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "?", ".", "wsl$", "wsl.localhost"})


# The host the tool call itself runs on, when its directory is a network share.
_OWN_HOST: contextvars.ContextVar[str] = contextvars.ContextVar("safegit_own_host", default="")


@contextlib.contextmanager
def own_host(cwd: str) -> Iterator[None]:
    """The host of ``cwd`` is in use anyway; its paths are judged like local ones."""
    token = _OWN_HOST.set(_unc_host(cwd))
    try:
        yield
    finally:
        _OWN_HOST.reset(token)


def is_remote_path(path: str) -> bool:
    """True for a UNC path on another host.

    Merely *resolving* such a path makes Windows contact the named host and
    offer the user's credentials, so a guard must never do it for a path that
    only appears in the text it is judging.
    """
    host = _unc_host(path)
    return bool(host) and host not in _LOCAL_HOSTS and host not in (
        os.environ.get("COMPUTERNAME", "").lower(),
        _OWN_HOST.get(),
    )


def names_remote_file(path: str) -> bool:
    """A file on a share of another host (not just text starting with ``//``)."""
    return is_remote_path(path) and bool(re.match(r"[\\/]{2}[^\\/\s]+[\\/]+[^\\/\s]", path))


def _unc_host(path: str) -> str:
    if os.name != "nt":
        return ""
    normalised = path.replace("/", "\\")
    if not normalised.startswith("\\\\"):
        return ""
    rest = normalised[2:]
    host, _, tail = rest.partition("\\")
    if host in ("?", ".") and tail.upper().startswith("UNC\\"):
        host = tail[4:].partition("\\")[0]
    return host.lower()


def resolve_directories(steps: Iterable[Step], cwd: str) -> tuple[list[str], bool]:
    """Directories a command may run in, and whether some are unknown.

    Only a ``cd`` that the command is chained to with ``&&`` is certain; after
    any other one the command may also run where it would have run without it.
    """
    current: list[str] = [cwd]
    unknown = False
    for kind, target in steps:
        if kind == STEP_UNKNOWN:
            unknown = True
            continue
        expanded = native_path(os.path.expanduser(target))
        absolute = os.path.isabs(expanded)
        moved = (
            [os.path.normpath(expanded)]
            if absolute
            else [os.path.normpath(os.path.join(base, expanded)) for base in current]
        )
        if kind == STEP_SURE:
            current = moved
            unknown = unknown and not absolute
        else:
            current = [*current, *(path for path in moved if path not in current)]
        if len(current) > MAX_DIRECTORIES:
            current, unknown = current[:MAX_DIRECTORIES], True
    return current, unknown


@dataclasses.dataclass(frozen=True)
class Span:
    """A bracketed or backticked part of a string that runs as commands."""

    start: int  # index of the opening character
    end: int  # index of the closing character
    opener: str  # "(", "{" or "`"
    body: str


def find_spans(text: str, *, powershell: bool) -> list[Span]:
    """Outermost command-running spans outside single quotes, in one pass."""
    escape = "`" if powershell else "\\"
    # Open contexts: (kind, start) with kind one of ( { ` ".
    stack: list[tuple[str, int]] = []
    closed: list[Span] = []
    index = 0
    length = len(text)
    while index < length:
        check_deadline(index)
        char = text[index]
        top = stack[-1][0] if stack else ""
        if char == escape and index + 1 < length:
            index += 2
            continue
        if top == '"':
            if char == '"':
                stack.pop()
            elif text.startswith("$(", index):
                stack.append(("(", index + 1))
                index += 1
            elif char == "`" and not powershell:
                stack.append(("`", index))
            index += 1
            continue
        if char == "'":
            end = text.find("'", index + 1)
            if end < 0:
                index += 1
                continue
            index = end + 1
            continue
        if char == '"':
            stack.append(('"', index))
        elif char == "`" and not powershell:
            if any(kind == "`" for kind, _ in stack):
                while stack:
                    kind, start = stack.pop()
                    if kind == "`":
                        closed.append(Span(start, index, "`", text[start + 1 : index]))
                        break
            else:
                stack.append(("`", index))
        elif char == "#" and not powershell and (index == 0 or text[index - 1] in " \t\n;"):
            newline = text.find("\n", index)
            if newline < 0:
                break
            index = newline
            continue
        elif char in _CLOSER:
            stack.append((char, index))
        elif char in ")}":
            opener = "(" if char == ")" else "{"
            if top == opener:
                _, start = stack.pop()
                closed.append(Span(start, index, opener, text[start + 1 : index]))
        index += 1
    # Keep the outermost ones; an opener that never closed hides nothing.
    closed.sort(key=lambda span: (span.start, -span.end))
    spans: list[Span] = []
    for span in closed:
        if not spans or span.start > spans[-1].end:
            spans.append(span)
    return spans


_CLOSER = {"(": ")", "{": "}"}


def mask(text: str, spans: Iterable[Span], openers: str) -> str:
    """Blank the interior of spans, keeping every index where it was."""
    out = list(text)
    for span in spans:
        if span.opener in openers:
            for index in range(span.start + 1, span.end):
                out[index] = "_"
    return "".join(out)


@dataclasses.dataclass(frozen=True)
class Heredoc:
    position: int  # index of "<<" in the text with the bodies removed
    body: str
    expands: bool  # unquoted tag: $(...) and backticks in the body run


_HEREDOC_OPERATOR = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|(\\?)([A-Za-z_][\w.-]*))")


def extract_heredocs(text: str) -> tuple[str, list[Heredoc]]:
    """Remove here-document bodies; text without a terminator is left alone."""
    if "<<" not in text:
        return text, []
    found: list[Heredoc] = []
    out: list[str] = []
    # (strip tabs, tag, expands, position)
    pending: list[tuple[bool, str, bool, int]] = []
    size = 0
    index = 0
    quote: str | None = None
    depth = 0

    def emit(piece: str) -> None:
        nonlocal size
        out.append(piece)
        size += len(piece)

    while index < len(text):
        char = text[index]
        if quote != "'" and char == "\\" and index + 1 < len(text):
            emit(text[index : index + 2])
            index += 2
            continue
        if quote:
            # "$(cat <<'EOF' ... EOF)" starts a here-document inside quotes.
            if quote == '"' and text.startswith("$(", index):
                depth += 1
            elif quote == '"' and depth and char == ")":
                depth -= 1
            if char == quote and not (depth and quote == '"'):
                quote = None
                emit(char)
                index += 1
                continue
            if quote == "'" or not depth:
                emit(char)
                index += 1
                continue
        elif char in ("'", '"'):
            quote = char
            depth = 0
            emit(char)
            index += 1
            continue
        if text.startswith("<<<", index):
            emit("<<<")
            index += 3
            continue
        if text.startswith("<<", index):
            match = _HEREDOC_OPERATOR.match(text, index)
            if match:
                tag = match.group(2) or match.group(3) or match.group(5)
                literal = match.group(5) is None or bool(match.group(4))
                pending.append((bool(match.group(1)), tag, not literal, size))
                emit(match.group(0))
                index = match.end()
                continue
        if char == "\n" and pending:
            emit("\n")
            index += 1
            for strip, tag, expands, position in pending:
                lines: list[str] = []
                cursor = index
                closed = False
                while cursor < len(text):
                    newline = text.find("\n", cursor)
                    end = len(text) if newline < 0 else newline
                    line = text[cursor:end].rstrip("\r")
                    cursor = min(end + 1, len(text))
                    if (line.lstrip("\t") if strip else line) == tag:
                        closed = True
                        break
                    lines.append(line)
                if not closed:
                    return text, []
                found.append(Heredoc(position, "\n".join(lines), expands))
                index = cursor
            pending = []
            continue
        emit(char)
        index += 1
    if pending:
        return text, []
    return "".join(out), found


# Commands that can give a variable a value the text does not show.
_VARIABLE_WRITERS = re.compile(
    r"(?:^|[;&|\n({`]|(?<![\w-])(?:while|until|if|do|then|else|elif|!|command|builtin)\s)[ \t]*"
    r"(?:(?:read|mapfile|readarray|eval|source|unset|let|getopts|declare|typeset|local|readonly|select|"
    r"printf\s+-v|set-variable|sv|new-variable|nv|clear-variable|remove-variable|param|iex|"
    r"invoke-expression)(?![\w./\\-])|\.\s)",
    re.IGNORECASE,
)
# PowerShell writes variables from anywhere: loops, common parameters.
_POWERSHELL_WRITERS = re.compile(
    r"(?<![\w-])foreach\s*\(|\s-(?:outvariable|ov|pipelinevariable|pv|errorvariable|ev|variable)\b|\bparam\s*\(",
    re.IGNORECASE,
)
_ASSIGNMENT = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.DOTALL)
_PLAIN_VALUE = re.compile(r"^[\w./:\\~+@%,=-]*$")
_QUOTED_VALUE = re.compile(r"^[^\"`$\n\r!]*$")


MAX_VARIABLE_TEXT = 20_000
MAX_VARIABLES = 32


class Variables:
    """Literal values assigned earlier in the same command string."""

    def __init__(self, *, powershell: bool, enabled: bool) -> None:
        self.powershell = powershell
        self.enabled = enabled
        # None: assigned more than once, or only perhaps.
        self._values: dict[str, tuple[str, ...] | None] = {}
        self._in_chain: set[str] = set()

    @classmethod
    def for_text(cls, text: str, *, powershell: bool) -> Variables:
        hidden = _VARIABLE_WRITERS.search(text) or (
            powershell and _POWERSHELL_WRITERS.search(text)
        )
        small = len(text) <= MAX_VARIABLE_TEXT
        return cls(powershell=powershell, enabled=small and not hidden)

    def child(self) -> Variables:
        copy = Variables(powershell=self.powershell, enabled=self.enabled)
        copy._values = dict(self._values)
        return copy

    def _key(self, name: str) -> str:
        return name.lower() if self.powershell else name

    def assign(self, name: str, values: tuple[str, ...], *, certain: bool, chained: bool) -> None:
        key = self._key(name)
        if key in self._values or not certain or any("$" in v or "`" in v for v in values):
            self._values[key] = None
            return
        self._values[key] = values
        if chained:
            self._in_chain.add(key)

    def forget(self, name: str) -> None:
        self._values[self._key(name)] = None

    def end_chain(self) -> None:
        """``false && X=a; use $X``: X is not known to be set after the chain."""
        for key in self._in_chain:
            self._values[key] = None
        self._in_chain.clear()

    def expansions(self, part: str) -> list[str]:
        """``part`` with known variables written out, one text per loop value."""
        if not self.enabled or "$" not in part or len(self._values) > MAX_VARIABLES:
            return [part]
        texts = [part]
        for key, values in self._values.items():
            if not values:
                continue
            expanded: list[str] = []
            for text in texts:
                for value in values:
                    expanded.append(self._replace(text, key, value))
            unique: list[str] = []
            for text in expanded:
                if text not in unique:
                    unique.append(text)
            if len(unique) > MAX_DIRECTORIES:
                return [part]
            texts = unique
        return texts

    def _replace(self, text: str, key: str, value: str) -> str:
        escape = "`" if self.powershell else "\\"
        out: list[str] = []
        index = 0
        quote: str | None = None
        while index < len(text):
            char = text[index]
            if quote != "'" and char == escape and index + 1 < len(text):
                out.append(text[index : index + 2])
                index += 2
                continue
            if char in ("'", '"') and quote in (None, char):
                quote = None if quote else char
                out.append(char)
                index += 1
                continue
            if char == "$" and quote != "'":
                match = re.match(r"\$(?:\{(\w+)\}|([A-Za-z_]\w*))", text[index:])
                name = (match.group(1) or match.group(2)) if match else ""
                follower = text[index + match.end() : index + match.end() + 1] if match else ""
                blocked = follower in (("[", ".", ":") if self.powershell else ("[",)) and follower
                if match and self._key(name) == key and not blocked:
                    allowed = _QUOTED_VALUE if quote == '"' else _PLAIN_VALUE
                    # An unquoted empty or split value changes the argument list.
                    if allowed.match(value) and (value or quote == '"'):
                        out.append(value)
                        index += match.end()
                        continue
            out.append(char)
            index += 1
        return "".join(out)

    def note_segment(self, part: str, tokens: list[str], *, certain: bool, chained: bool) -> None:
        """Record what one segment assigns."""
        stripped = part.strip()
        if self.powershell:
            match = re.match(
                r"^\$([A-Za-z_]\w*)\s*=\s*(?:'([^'$`]*)'|\"([^\"$`]*)\")\s*$", stripped
            )
            if match:
                value = match.group(2) if match.group(2) is not None else match.group(3)
                self.assign(match.group(1), (value,), certain=certain, chained=chained)
                return
            for name in re.findall(r"\$([A-Za-z_]\w*)\s*(?:[-+*/%]|\?\?)?=(?!=)", stripped):
                self.forget(name)
            return
        words = tokens[1:] if tokens and tokens[0] == "export" else tokens
        if words and all(_ASSIGNMENT.match(word) for word in words):
            for word in words:
                match = _ASSIGNMENT.match(word)
                assert match is not None
                # tokenize() removed the quotes: an expansion is still visible as "$".
                self.assign(match.group(1), (match.group(2),), certain=certain, chained=chained)
            return
        if len(words) > 3 and words[0] == "for" and words[2] == "in":
            values = tuple(words[3:])
            plain = all(_PLAIN_VALUE.match(v) and not v.startswith("~") for v in values)
            if plain and values and len(values) <= MAX_DIRECTORIES:
                self.assign(words[1], values, certain=certain, chained=False)
            else:
                self.forget(words[1])
            return
        for match in re.finditer(r"(?:^|\s)([A-Za-z_]\w*)\+?=", stripped):
            self.forget(match.group(1))


_REDIRECT = re.compile(r"(?:\d|&|\*)?>>?\|?\s*(&?\S*)")
_HARMLESS_TARGET = re.compile(
    r"^(?:&(?:\d+-?|-)|/dev/(?:null|stdout|stderr|tty)|\$null|nul)$", re.IGNORECASE
)


def redirect_targets(segment: str) -> list[str]:
    """Files a segment redirects output into (``2>&1`` and ``/dev/null`` excluded)."""
    targets: list[str] = []
    index = 0
    quote: str | None = None
    while index < len(segment):
        check_deadline(index)
        char = segment[index]
        if quote:
            if char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            index += 1
            continue
        if char == ">":
            # "->", "=>" and ">=" are code or comparisons, yet a shell would
            # still redirect: only the target decides.
            match = re.match(r">>?\|?\s*", segment[index:])
            assert match is not None
            start = index + match.end()
            target = _word(segment, start)
            if not _HARMLESS_TARGET.match(target):
                targets.append(target)
            index = max(start + len(target), index + 1)
            continue
        index += 1
    return targets


def _word(text: str, start: int) -> str:
    out: list[str] = []
    quote: str | None = None
    for char in text[start:]:
        if quote:
            if char == quote:
                quote = None
                continue
        elif char in ("'", '"'):
            quote = char
            continue
        elif char.isspace() or char in ";|<>)":
            break
        out.append(char)
    return "".join(out)


_STRING_LITERAL = re.compile(
    r"'''(?P<a>.*?)'''|\"\"\"(?P<b>.*?)\"\"\"|'(?P<c>(?:\\.|[^'\\\n])*)'|\"(?P<d>(?:\\.|[^\"\\\n])*)\"|`(?P<e>(?:\\.|[^`\\])*)`",
    re.DOTALL,
)
MAX_LITERALS = 5000
MAX_CODE_CHARS = 60_000


def code_commands(code: str) -> tuple[list[str], bool]:
    """Shell texts a program could run: its literals, and literal lists joined.

    The second value is False when the program has too many literals to look
    at all of them.
    """
    commands: list[str] = []
    run: list[str] = []
    last_end = -1

    def flush() -> None:
        if len(run) > 1:
            commands.append(" ".join(run))

    if len(code) > MAX_CODE_CHARS:
        return [], False
    for count, match in enumerate(_STRING_LITERAL.finditer(code)):
        if count >= MAX_LITERALS:
            return commands, False
        value = next(group for group in match.groups() if group is not None)
        value = value.replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n")
        joined = last_end >= 0 and _joins(code, last_end, match.start())
        if run and not joined:
            flush()
            run = []
        run.append(value)
        commands.append(value)
        last_end = match.end()
    flush()
    if any(text.strip().lower() in ("git", "git.exe") for text in commands) and not any(
        _STARTS_GIT.match(text) for text in commands
    ):
        # A program list that starts with "git" and continues with a value.
        commands.append("git $UNKNOWN")
    unique = list(dict.fromkeys(text for text in commands if _MENTIONS_GIT.search(text)))
    return unique, True




def _joins(code: str, start: int, end: int) -> bool:
    """Only separators and comments stand between two adjacent literals."""
    index = start
    while index < end:
        char = code[index]
        if char in " \t\r\n,[](){}+":
            index += 1
        elif char == "#" or code.startswith("//", index):
            newline = code.find("\n", index, end)
            if newline < 0:
                return False
            index = newline + 1
        elif code.startswith("/*", index):
            close = code.find("*/", index + 2, end)
            if close < 0:
                return False
            index = close + 2
        else:
            return False
    return True


_STARTS_GIT = re.compile(r"\s*git(?:\.exe)?\s+\S", re.IGNORECASE)
_MENTIONS_GIT = re.compile(r"(?<![\w.-])git(?:\.exe)?(?![\w-])", re.IGNORECASE)
