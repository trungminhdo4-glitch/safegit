"""Structural command-string parsing for SafeGit.

This module deliberately does not try to be a complete shell parser.  It
extracts the *structure* that matters for a safety decision:

* how many commands a single string contains (``;``, ``&&``, ``||``, ``|``,
  ``&``, newlines),
* what the argv of each command is (quote-aware, Windows-friendly),
* which interpreter wrappers hide a nested command string
  (``bash -c``, ``powershell -Command``, ``cmd /c``, ``python -c``, ...),
* command substitutions (``$(...)`` and backticks), sub-shells and
  PowerShell script blocks (``(...)``, ``{...}``) which contain commands
  that would run as well,
* PowerShell indirection (``Invoke-Expression``, ``Start-Process``,
  ``-EncodedCommand``) and arguments that are only known at run time
  (``$VAR``, ``@splat``).

Bash and PowerShell differ where it matters for safety: the escape
character (backslash vs. backtick) and whether a statement that starts with
``$`` runs a command (bash: ``$cmd args``) or is an expression (PowerShell).
:func:`parse` therefore takes a *dialect*; nested ``pwsh -Command`` bodies
are always parsed as PowerShell.

Everything that cannot be resolved is reported through
:attr:`ParseResult.unknown_reasons` so the caller can escalate instead of
guessing.  SafeGit never assumes "parsed fine" when it did not.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import re

from . import shellscope

MAX_SEGMENTS = 64
MAX_NESTING_DEPTH = 4
MAX_COMMAND_CHARS = 200_000

OPERATORS = ("&&", "||", "|&", ";", "|", "&", "\n")

DIALECT_BASH = "bash"
DIALECT_POWERSHELL = "powershell"

_POWERSHELL_PROGRAMS = frozenset({"pwsh", "pwsh.exe", "powershell", "powershell.exe"})
_INVOKE_EXPRESSION = frozenset({"iex", "invoke-expression"})
_START_PROCESS = frozenset({"start-process", "saps", "start"})
# Shell keywords that are followed by an ordinary command in the same segment.
_LEADING_KEYWORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!"})
_POWERSHELL_ASSIGNMENT_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "??="})
_POWERSHELL_GLUED_ASSIGNMENT = re.compile(r"^\$[A-Za-z_][\w:]*(?:[-+*/%]|\?\?)?=(?P<rest>.+)$")
_DYNAMIC_AFTER_DOLLAR = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{(?!@*#$:"
)

_INTERPRETER_WRAPPERS = {
    "bash": ("-c",),
    "sh": ("-c",),
    "zsh": ("-c",),
    "dash": ("-c",),
    "ksh": ("-c",),
    "cmd": ("/c", "/C", "/k", "/K"),
    "cmd.exe": ("/c", "/C", "/k", "/K"),
    "powershell": ("-command", "-c", "-Command", "-C"),
    "powershell.exe": ("-command", "-c", "-Command", "-C"),
    "pwsh": ("-command", "-c", "-Command", "-C"),
    "pwsh.exe": ("-command", "-c", "-Command", "-C"),
    "python": ("-c",),
    "python3": ("-c",),
    "python.exe": ("-c",),
    "node": ("-e", "--eval"),
    "perl": ("-e",),
    "ruby": ("-e",),
    "php": ("-r",),
}

_TRANSPARENT_PREFIXES = {
    "sudo",
    "doas",
    "env",
    "nohup",
    "command",
    "builtin",
    "exec",
    "time",
    "nice",
    "ionice",
    "setsid",
    "stdbuf",
    "gtimeout",
}

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_INTERPRETER_PROGRAMS = frozenset(
    {
        "python",
        "python3",
        "python.exe",
        "node",
        "node.exe",
        "pwsh",
        "pwsh.exe",
        "powershell",
        "powershell.exe",
        "perl",
        "ruby",
        "php",
        "bash",
        "sh",
        "zsh",
        "dash",
        "cmd",
        "cmd.exe",
    }
)
_TIMEOUT_TAKES_VALUE = {"timeout", "gtimeout"}
_NICE_TAKES_VALUE = {"nice", "ionice"}
_WRAPPER_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "sudo": frozenset(
        {"-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "--user", "--group"}
    ),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "--class", "--classdata", "--pid"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
}


@dataclasses.dataclass(frozen=True)
class ParsedCommand:
    """One command found in a command string."""

    argv: tuple[str, ...]
    raw: str
    nested_depth: int
    from_substitution: bool = False
    env_assignments: tuple[tuple[str, str], ...] = ()
    # Aligned with argv: True where the token is only known at run time
    # ($VAR, ${VAR}, $(...), bash backticks, PowerShell @splat).
    dynamic: tuple[bool, ...] = ()
    # Directory changes before this command, oldest first (shellscope.Step).
    steps: tuple[shellscope.Step, ...] = ()
    # Commands of one pipeline share a number: data flows between them.
    pipeline: int = 0
    # Here-document bodies this command reads.
    heredocs: tuple[str, ...] = ()

    @property
    def program(self) -> str:
        if not self.argv:
            return ""
        return self.argv[0]


@dataclasses.dataclass
class ParseResult:
    commands: list[ParsedCommand]
    unknown_reasons: list[str]
    truncated: bool = False
    # Interpreter commands whose program text is not part of the string.
    opaque: list[ParsedCommand] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "command_count": len(self.commands),
            "commands": [list(c.argv) for c in self.commands],
            "unknown_reasons": list(self.unknown_reasons),
            "truncated": self.truncated,
        }


def basename(token: str) -> str:
    """Return the lowercased file name of a program token."""
    cleaned = token.strip().strip('"').strip("'")
    for sep in ("\\", "/"):
        if sep in cleaned:
            cleaned = cleaned.rsplit(sep, 1)[1]
    return cleaned.lower()


def split_segments(
    command: str, dialect: str = DIALECT_BASH
) -> tuple[list[str], bool]:
    """Split a command string on unquoted shell operators."""
    parts, truncated = split_parts(command, dialect)
    return [part for part, _operator, _start in parts], truncated


def split_parts(
    command: str, dialect: str = DIALECT_BASH
) -> tuple[list[tuple[str, str, int]], bool]:
    """Split a command string on unquoted shell operators.

    Returns ``(parts, truncated)`` with one ``(text, operator after it,
    start index)`` per segment.  Quote state is tracked so that
    ``echo "a;b"`` stays a single segment; command substitutions are
    returned as part of their segment (they are scanned separately).
    The escape character is the backslash in bash and the backtick in
    PowerShell, where ``echo a\\; git status`` really is two statements.
    """
    escape = "`" if dialect == DIALECT_POWERSHELL else "\\"
    segments: list[tuple[str, str, int]] = []
    begin = 0
    current: list[str] = []
    quote: str | None = None
    index = 0
    truncated = False
    length = len(command)

    while index < length:
        char = command[index]

        if quote:
            current.append(char)
            if char == escape and quote == '"' and index + 1 < length:
                current.append(command[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue

        if char in ("'", '"'):
            quote = char
            current.append(char)
            index += 1
            continue

        if char == escape and index + 1 < length:
            current.append(char)
            current.append(command[index + 1])
            index += 2
            continue

        if char == "#" and (not current or current[-1].isspace()):
            # A comment runs to the end of the line; "#" inside a word does not.
            newline = command.find("\n", index)
            index = length if newline < 0 else newline
            continue

        matched = None
        for operator in OPERATORS:
            if command.startswith(operator, index):
                matched = operator
                break

        if matched in ("&", "|") and current and current[-1] == ">":
            matched = None
        elif matched == "&" and command.startswith("&>", index):
            matched = None

        if matched == "&" and not "".join(current).strip():
            # A leading "&" is PowerShell's call operator ("& $exe args"),
            # not a separator; keep it so the program after it is checked.
            matched = None

        if matched is None:
            current.append(char)
            index += 1
            continue

        segments.append(("".join(current), matched, begin))
        current = []
        index += len(matched)
        begin = index
        if len(segments) >= MAX_SEGMENTS:
            truncated = True
            segments.append((command[index:], "", begin))
            return segments, truncated

    segments.append(("".join(current), "", begin))
    return segments, truncated


def tokenize(segment: str, dialect: str = DIALECT_BASH) -> list[str]:
    """Split one segment into argv tokens, honouring single/double quotes.

    Backslashes are preserved outside quotes and inside double quotes
    unless they escape a quote character, which keeps Windows paths
    intact (``C:\\Program Files\\Git\\git.exe``).  In PowerShell the
    backtick is the escape character and is removed, so ``g`it`` and
    ```--hard`` read as ``git`` and ``--hard``.
    """
    return [token for token, _dynamic in tokenize_marked(segment, dialect)]


def tokenize_marked(
    segment: str, dialect: str = DIALECT_BASH
) -> list[tuple[str, bool]]:
    """Like :func:`tokenize`, flagging tokens only known at run time.

    A token is dynamic when it contains an expansion outside single quotes
    (``$VAR``, ``${VAR}``, ``$(...)``, ``$env:X``), a bash backtick
    substitution, or is a PowerShell splat (``@args``).
    """
    powershell = dialect == DIALECT_POWERSHELL
    tokens: list[tuple[str, bool]] = []
    current: list[str] = []
    dynamic = False
    quote: str | None = None
    index = 0
    length = len(segment)

    def flush() -> None:
        nonlocal current, dynamic
        if current:
            tokens.append(("".join(current), dynamic))
        current = []
        dynamic = False

    while index < length:
        char = segment[index]

        if (
            char == "$"
            and quote != "'"
            and index + 1 < length
            and segment[index + 1] in _DYNAMIC_AFTER_DOLLAR
        ):
            dynamic = True

        if quote:
            if powershell and char == "`" and quote == '"' and index + 1 < length:
                current.append(segment[index + 1])
                index += 2
                continue
            if not powershell and char == "\\" and quote == '"' and index + 1 < length:
                nxt = segment[index + 1]
                if nxt in ('"', "\\"):
                    current.append(nxt)
                    index += 2
                    continue
                current.append(char)
                index += 1
                continue
            if not powershell and char == "`" and quote == '"':
                dynamic = True
            if char == quote:
                quote = None
                index += 1
                continue
            current.append(char)
            index += 1
            continue

        if char in ("'", '"'):
            quote = char
            index += 1
            continue

        if char == "`":
            if powershell:
                if index + 1 < length and not segment[index + 1].isspace():
                    current.append(segment[index + 1])
                    index += 2
                    continue
                flush()
                index += 2
                continue
            dynamic = True

        if (
            powershell
            and char == "@"
            and not current
            and index + 1 < length
            and (segment[index + 1].isalpha() or segment[index + 1] in "_(")
        ):
            dynamic = True

        if (
            not powershell
            and char == "\\"
            and index + 1 < length
            and segment[index + 1].isspace()
        ):
            flush()
            index += 2
            continue

        if char.isspace():
            flush()
            index += 1
            continue

        current.append(char)
        index += 1

    flush()
    return tokens


def strip_wrappers(tokens: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Remove env assignments and transparent command prefixes.

    Returns the remaining argv plus the environment assignments that were
    stripped, because ``HUSKY=0 git commit`` and similar prefixes matter
    for the safety decision even though they are not argv.
    """
    result = list(tokens)
    assignments: list[tuple[str, str]] = []
    changed = True
    while changed and result:
        changed = False
        while result and _ENV_ASSIGN_RE.match(result[0]):
            key, _, value = result[0].partition("=")
            assignments.append((key, value))
            result = result[1:]
            changed = True
        if not result:
            return result, assignments
        head = basename(result[0])
        if head in ("xargs",):
            consumed, nested = _strip_xargs(args=result)
            if nested:
                return nested, assignments
            result = consumed
            changed = True
            continue
        if head in _TRANSPARENT_PREFIXES:
            result = result[1:]
            values = _WRAPPER_VALUE_OPTIONS.get(head, frozenset())
            while result and result[0].startswith("-"):
                takes_value = result[0] in values
                result = result[1:]
                if takes_value and result:
                    result = result[1:]
            changed = True
            continue
        if head in _TIMEOUT_TAKES_VALUE:
            result = _strip_timeout_prefix(result[1:], head)
            changed = True
            continue
        if head in _NICE_TAKES_VALUE:
            result = result[1:]
            while result and result[0].startswith("-"):
                token = result[0]
                result = result[1:]
                if token in ("-n", "--adjustment") and result:
                    result = result[1:]
            changed = True
            continue
        if result and result[0] in ("&", "."):
            result = result[1:]
            changed = True
            continue
        if len(result) > 1 and result[0].lower() in _LEADING_KEYWORDS:
            result = result[1:]
            changed = True
    return result, assignments


def _strip_timeout_prefix(tokens: list[str], head: str) -> list[str]:
    """Skip ``timeout`` options (including their values) and the duration."""
    result = list(tokens)
    value_options = {"-s", "--signal", "-k", "--kill-after"}
    while result and result[0].startswith("-"):
        token = result[0]
        result = result[1:]
        if token in value_options and result:
            result = result[1:]
    if result:
        result = result[1:]
    return result


def _strip_xargs(args: list[str]) -> tuple[list[str], list[str]]:
    """Return the command that xargs would run after its own options."""
    index = 1
    value_options = {
        "-a",
        "--arg-file",
        "-d",
        "--delimiter",
        "-E",
        "--eof",
        "-I",
        "--replace",
        "-L",
        "--max-lines",
        "-n",
        "--max-args",
        "-P",
        "--max-procs",
        "-s",
        "--max-chars",
    }
    while index < len(args):
        token = args[index]
        if token == "--":
            index += 1
            break
        if not token.startswith("-"):
            break
        if token in value_options:
            index += 2
            continue
        index += 1
    return args[:1], args[index:]


def _interpreter_body(argv: list[str]) -> str | None:
    if not argv:
        return None
    head = basename(argv[0])
    flags = _INTERPRETER_WRAPPERS.get(head)
    if not flags:
        return None
    lowered_flags = {flag.lower() for flag in flags}
    for index, token in enumerate(argv[1:], start=1):
        candidate = token
        if candidate.startswith("//"):
            candidate = "/" + candidate[2:]
        if candidate.lower() in lowered_flags:
            if index + 1 < len(argv):
                return " ".join(argv[index + 1 :])
            return None
        if (
            candidate.startswith("-")
            and not candidate.startswith("--")
            and len(candidate) > 2
        ):
            for char in candidate[1:]:
                if ("-" + char.lower()) in lowered_flags:
                    if index + 1 < len(argv):
                        return " ".join(argv[index + 1 :])
                    return None
    return None


# PowerShell host parameters that take a value (``pwsh -?``).  Parameter
# names are case-insensitive, may start with "/" on Windows PowerShell and
# have no combined short form, so "-NonInteractive" is not "-c".
_POWERSHELL_VALUE_PARAMETERS = frozenset(
    {
        "-executionpolicy",
        "-ex",
        "-ep",
        "-workingdirectory",
        "-wd",
        "-windowstyle",
        "-w",
        "-configurationname",
        "-config",
        "-configurationfile",
        "-outputformat",
        "-o",
        "-of",
        "-inputformat",
        "-inp",
        "-if",
        "-version",
        "-v",
        "-psconsolefile",
        "-custompipename",
        "-settingsfile",
        "-settings",
        "-encodedarguments",
        "-ea",
    }
)


def _powershell_body(
    argv: list[str], dynamic: list[bool]
) -> tuple[str | None, str | None]:
    """Return ``(body, unknown_reason)`` for a ``pwsh``/``powershell`` call.

    ``-Command`` (and its prefixes from four characters, plus ``-c``) yields
    the rest of the line; ``-EncodedCommand`` is decoded.  A command read
    from stdin (``-Command -``), an undecodable payload, a script file, a
    positional argument or a command string built from variables cannot be
    inspected and yields ``(None, ...)``.
    """
    index = 1
    while index < len(argv):
        token = argv[index]
        name = token.lower()
        if name.startswith("/"):
            name = "-" + name[1:]
        if not name.startswith("-") or name in ("-", "--"):
            return None, None
        if name == "-c" or (len(name) >= 4 and "-command".startswith(name)):
            body = " ".join(argv[index + 1 :]).strip()
            if not body or body == "-":
                return None, "POWERSHELL_COMMAND_FROM_STDIN"
            if any(dynamic[index + 1 :]):
                return None, "POWERSHELL_COMMAND_IS_DYNAMIC"
            return body, None
        if name in ("-e", "-ec") or (
            len(name) >= 4 and "-encodedcommand".startswith(name)
        ):
            if index + 1 >= len(argv):
                return None, "POWERSHELL_ENCODED_COMMAND_UNREADABLE"
            try:
                decoded = base64.b64decode(argv[index + 1], validate=True).decode(
                    "utf-16-le"
                )
            except (binascii.Error, ValueError):
                return None, "POWERSHELL_ENCODED_COMMAND_UNREADABLE"
            if not decoded.strip():
                return None, "POWERSHELL_ENCODED_COMMAND_UNREADABLE"
            return decoded, None
        if name in ("-f", "-file") or (len(name) >= 3 and "-file".startswith(name)):
            return None, None
        if name in _POWERSHELL_VALUE_PARAMETERS:
            index += 2
            continue
        index += 1
    return None, None


def _invoke_expression_body(argv: list[str]) -> str | None:
    """The string ``Invoke-Expression`` evaluates, or None (piped input)."""
    args = list(argv[1:])
    if args and args[0].lower() in ("-command", "-c", "-co", "-com", "-comm"):
        args = args[1:]
    body = " ".join(args).strip()
    return body or None


_START_PROCESS_ALIASES = {
    "-path": "-filepath",
    "-pspath": "-filepath",
    "-args": "-argumentlist",
    "-lup": "-loaduserprofile",
}
_START_PROCESS_VALUE_PARAMETERS = (
    "-filepath",
    "-argumentlist",
    "-workingdirectory",
    "-verb",
    "-windowstyle",
    "-redirectstandardoutput",
    "-redirectstandarderror",
    "-redirectstandardinput",
    "-credential",
    "-environment",
)
_START_PROCESS_SWITCHES = (
    "-nonewwindow",
    "-wait",
    "-passthru",
    "-usenewenvironment",
    "-loaduserprofile",
    "-whatif",
    "-confirm",
)


def _resolve_parameter(name: str) -> str | None:
    """Resolve a (possibly abbreviated) Start-Process parameter name."""
    if name in _START_PROCESS_ALIASES:
        return _START_PROCESS_ALIASES[name]
    known = _START_PROCESS_VALUE_PARAMETERS + _START_PROCESS_SWITCHES
    if name in known:
        return name
    candidates = [option for option in known if option.startswith(name)]
    return candidates[0] if len(candidates) == 1 else None


def _start_process_body(argv: list[str]) -> str | None:
    """The command line ``Start-Process`` (or ``start``) would launch.

    Unrecognised tokens are kept as arguments rather than dropped, so an
    unusual spelling can only make the result stricter.
    """
    file_path: str | None = None
    arguments: list[str] = []
    positional = 0
    index = 1

    def take_list(start: int) -> tuple[list[str], int]:
        values = [argv[start]]
        cursor = start + 1
        while cursor < len(argv) and (
            values[-1].endswith(",") or argv[cursor].startswith(",")
        ):
            values.append(argv[cursor])
            cursor += 1
        return values, cursor

    while index < len(argv):
        token = argv[index]
        resolved = (
            _resolve_parameter(token.lower())
            if token.startswith("-") and len(token) > 1
            else None
        )
        if resolved in _START_PROCESS_SWITCHES:
            index += 1
            continue
        if resolved in _START_PROCESS_VALUE_PARAMETERS:
            if index + 1 >= len(argv):
                break
            if resolved == "-filepath":
                file_path = argv[index + 1]
                index += 2
            elif resolved == "-argumentlist":
                values, index = take_list(index + 1)
                arguments.extend(values)
            else:
                index += 2
            continue
        if file_path is None and positional == 0:
            file_path = token
            positional += 1
            index += 1
            continue
        values, index = take_list(index)
        arguments.extend(values)
        positional += 1
    if not file_path:
        return None
    pieces = [file_path]
    for value in arguments:
        pieces.extend(part for part in value.split(",") if part.strip())
    return " ".join(pieces)


def _indirect_program(raw: list[str], tokens: list[str], dialect: str) -> bool:
    """True when the program to run is computed rather than written out."""
    if len(raw) > 1 and raw[0] in ("&", ".") and raw[1][:1] in ("(", "[", "$"):
        return True
    program = tokens[0]
    if program.startswith("[") and "]::" in program:
        return True
    if dialect == DIALECT_POWERSHELL:
        # Only reached for a "$..." statement that runs code by itself.
        return program.startswith("$")
    return program.startswith("$") or "$(" in program or "`" in program


# Expression members that execute code: $sb.Invoke(), .InvokeScript(...),
# [powershell]::Create().AddScript(...), $ExecutionContext.InvokeCommand.
_POWERSHELL_EXECUTING_MEMBER = re.compile(
    r"(?i)\.(?:invoke\w*|addscript|addcommand|begininvoke)\s*\(|\$executioncontext\b"
)


def _powershell_statement(
    tokens: list[str], dynamic: list[bool]
) -> tuple[list[str], list[bool]]:
    """Reduce a PowerShell statement that starts with ``$`` to its command.

    ``$x = git status`` runs ``git status``; any other statement starting
    with a variable (``$_.Name``, ``$a -eq 1``) is an expression and runs
    nothing by itself (script blocks and sub-expressions in it are parsed
    separately), unless it calls a member that executes code; that one is
    returned unchanged so the caller reports it as indirect.
    """
    while tokens and tokens[0].startswith("$"):
        if any(_POWERSHELL_EXECUTING_MEMBER.search(token) for token in tokens):
            return tokens, dynamic
        if len(tokens) > 1 and tokens[1] in _POWERSHELL_ASSIGNMENT_OPS:
            tokens, dynamic = tokens[2:], dynamic[2:]
            continue
        glued = _POWERSHELL_GLUED_ASSIGNMENT.match(tokens[0])
        if glued:
            tokens = [glued.group("rest"), *tokens[1:]]
            dynamic = [True, *dynamic[1:]]
            continue
        return [], []
    return tokens, dynamic


@dataclasses.dataclass
class _Pending:
    """A string that still has to be parsed."""

    text: str
    depth: int
    from_substitution: bool
    dialect: str
    steps: list[shellscope.Step]
    variables: shellscope.Variables | None
    pipeline: int
    # Program source: its commands count, its syntax errors mean nothing.
    is_code: bool = False
    # Program source read as if it were shell: whatever is found counts, but
    # nothing is lost when it is not read to the end.
    is_guess: bool = False


_CODE_PROGRAMS = frozenset(
    {"python", "python3", "python.exe", "node", "node.exe", "perl", "ruby", "php"}
)
_RUNS_FILES = frozenset({"source", ".", "eval", "xargs", "chmod", "ssh", "wsl", "su", "parallel"})
_WORKDIR_PARAMETERS = frozenset({"-wd", "-workingdirectory", "--cd", "--chdir"})


def parse(command: str, dialect: str = DIALECT_BASH) -> ParseResult:
    """Parse a command string into commands plus explicit unknowns.

    ``dialect`` is the shell that will run the string: ``"bash"`` (also used
    for sh/cmd) or ``"powershell"``.
    """
    if not isinstance(command, str) or not command.strip():
        return ParseResult(commands=[], unknown_reasons=[])
    return _Parser().run(command, dialect)


def parse_code(code: str) -> ParseResult:
    """Commands a program text may run, judged like an inline ``-c`` body."""
    return _Parser().run_code(code)


def opaque_reason(command: ParsedCommand) -> str:
    return "INTERPRETER_WITHOUT_COMMAND_FLAG:%s" % basename(command.argv[0])


class _Parser:
    def __init__(self) -> None:
        self.commands: list[ParsedCommand] = []
        self.unknown_reasons: list[str] = []
        self.truncated = False
        self.pending: list[_Pending] = []
        self.pipelines = 0
        self.opaque: list[ParsedCommand] = []
        self.guesses: list[_Pending] = []

    def run(self, command: str, dialect: str) -> ParseResult:
        if len(command) > MAX_COMMAND_CHARS:
            self.unknown_reasons.append("COMMAND_TOO_LONG_TRUNCATED")
            command = command[:MAX_COMMAND_CHARS]
            self.truncated = True
        self.pending.append(_Pending(command, 0, False, dialect, [], None, 0))
        return self._drain()

    def run_code(self, code: str) -> ParseResult:
        if len(code) > MAX_COMMAND_CHARS * 3:
            return ParseResult([], ["COMMAND_TOO_LONG_TRUNCATED"], truncated=True)
        self._nest_code(code, _Pending("", 0, False, DIALECT_BASH, [], None, 0), [])
        return self._drain()

    def _drain(self) -> ParseResult:
        seen = 0
        while self.pending:
            item = self.pending.pop(0)
            if seen >= MAX_SEGMENTS:
                self.unknown_reasons.append("SEGMENT_LIMIT_REACHED")
                self.truncated = True
                break
            seen += 1
            self._parse_text(item)
        for seen, item in enumerate(self.guesses):
            if seen >= MAX_SEGMENTS:
                break
            self._parse_text(item)
        if self.truncated:
            self.unknown_reasons.append("PARSE_TRUNCATED")
        return ParseResult(
            commands=self.commands,
            unknown_reasons=self.unknown_reasons,
            truncated=self.truncated,
            opaque=self.opaque,
        )

    def _unknown(self, reason: str, *, is_code: bool) -> None:
        if not is_code:
            self.unknown_reasons.append(reason)

    def _nest(
        self,
        body: str,
        parent: _Pending,
        *,
        dialect: str,
        steps: list[shellscope.Step],
        variables: shellscope.Variables | None,
        from_substitution: bool = False,
        is_code: bool = False,
        is_guess: bool = False,
    ) -> None:
        if not body.strip():
            return
        is_code = is_code or parent.is_code
        is_guess = is_guess or parent.is_guess
        if parent.depth + 1 > MAX_NESTING_DEPTH:
            self._unknown("NESTING_DEPTH_EXCEEDED", is_code=is_guess)
            return
        self.pipelines += 1
        (self.guesses if is_guess else self.pending).append(
            _Pending(
                body,
                parent.depth + 1,
                from_substitution,
                dialect,
                list(steps),
                variables,
                self.pipelines,
                is_code,
                is_guess,
            )
        )

    def _parse_text(self, item: _Pending) -> None:
        powershell = item.dialect == DIALECT_POWERSHELL
        text = item.text
        heredocs: list[shellscope.Heredoc] = []
        if not powershell and not item.is_code:
            text, heredocs = shellscope.extract_heredocs(text)
        variables = item.variables
        if variables is None:
            variables = shellscope.Variables.for_text(text, powershell=powershell)
        spans = shellscope.find_spans(text, powershell=powershell)
        # A bash sub-shell is parsed on its own; splitting it here as well would
        # judge its commands a second time, without its own directory changes.
        masked = shellscope.mask(text, spans, "`" if powershell else "(`")
        parts, was_truncated = split_parts(masked, item.dialect)
        if was_truncated:
            self.truncated = self.truncated or not item.is_code
            self._unknown("SEGMENT_LIMIT_REACHED", is_code=item.is_code)

        steps = list(item.steps)
        previous = ""
        self.pipelines += 1
        position = 0
        runs_files = heredocs and self._runs_files(masked, item.dialect)
        for part, operator, start in parts:
            end = start + len(part)
            # The masked text only serves to find the boundaries.
            position = end
            if previous not in ("|", "|&"):
                self.pipelines += 1
            if previous not in ("&&", "|", "|&"):
                if previous != "||":
                    steps = shellscope.settle(steps)
                variables.end_chain()
            inner = [span for span in spans if start <= span.start < max(end, start + 1)]
            docs = [doc for doc in heredocs if start <= doc.position < max(end, start + 1)]
            before = list(steps)
            for expanded in variables.expansions(part):
                step = self._parse_part(
                    expanded, item, variables, before, docs, conditional=previous == "||"
                )
                if step is None:
                    continue
                uncertain = previous == "||" or operator in ("|", "|&", "&")
                steps.append(step if not uncertain else shellscope.loosen([step])[0])
            for span in inner:
                body_steps = list(before)
                if span.opener == "{" or powershell:
                    # Function bodies, groups and script blocks share the
                    # directory of the text around them.
                    steps.extend(self._leaked_steps(span.body, item.dialect))
                self._nest(
                    span.body,
                    item,
                    dialect=item.dialect,
                    steps=body_steps,
                    variables=variables.child(),
                    from_substitution=True,
                )
            for doc in docs:
                if doc.expands:
                    for span in shellscope.find_spans(
                        doc.body.replace("'", " ").replace('"', " "), powershell=False
                    ):
                        dollar = span.opener == "(" and doc.body[span.start - 1 : span.start] == "$"
                        if dollar or span.opener == "`":
                            self._nest(
                                doc.body[span.start + 1 : span.end],
                                item,
                                dialect=DIALECT_BASH,
                                steps=before,
                                variables=variables.child(),
                                from_substitution=True,
                            )
                if runs_files:
                    # The text may be a script that a later command executes.
                    self._nest(
                        doc.body, item, dialect=DIALECT_BASH, steps=before, variables=None
                    )
            tokens = tokenize(part, item.dialect)
            variables.note_segment(
                part,
                tokens,
                certain=previous not in ("||", "|", "|&")
                and operator not in ("|", "|&", "&")
                and not (tokens and tokens[0].lower() in _LEADING_KEYWORDS),
                chained=previous == "&&",
            )
            previous = operator
        del position

    def _runs_files(self, text: str, dialect: str) -> bool:
        """True when some command may execute a file this string wrote."""
        for part, _operator, _start in split_parts(text, dialect)[0]:
            tokens, _ = strip_wrappers(tokenize(part, dialect))
            if not tokens:
                continue
            head = basename(tokens[0])
            if head in _RUNS_FILES or part.strip().startswith((". ", "source ")):
                return True
            if head in _INTERPRETER_PROGRAMS:
                if head not in _CODE_PROGRAMS:
                    return True
                continue
            if ("/" in tokens[0] or "\\" in tokens[0] or tokens[0].startswith("$")) and not (
                head in _GIT_HEADS
            ):
                return True
        return False

    def _leaked_steps(self, body: str, dialect: str) -> list[shellscope.Step]:
        """Directory changes inside a block that stay in effect after it."""
        found: list[shellscope.Step] = []
        for part, _operator, _start in split_parts(body.replace("{", ";").replace("}", ";"), dialect)[0]:
            marked = tokenize_marked(part.replace("(", " ").replace(")", " "), dialect)
            argv = [token for token, _ in marked]
            tokens, _ = strip_wrappers(argv)
            if not tokens:
                continue
            dynamic = [flag for _, flag in marked][len(argv) - len(tokens) :]
            step = shellscope.directory_step(
                tokens, dynamic, kind=shellscope.STEP_MAYBE, program=basename(tokens[0])
            )
            if step is not None:
                found.append(step)
        return found

    def _parse_part(
        self,
        part: str,
        item: _Pending,
        variables: shellscope.Variables,
        steps: list[shellscope.Step],
        docs: list[shellscope.Heredoc],
        *,
        conditional: bool,
    ) -> shellscope.Step | None:
        """Parse one command; returns the directory change it performs."""
        current = item.dialect
        marked = tokenize_marked(part, current)
        raw = [token for token, _ in marked]
        tokens, assignments = strip_wrappers(raw)
        # strip_wrappers only removes leading tokens: re-align the flags.
        dynamic = [flag for _, flag in marked][len(raw) - len(tokens) :]
        if (
            tokens
            and current == DIALECT_POWERSHELL
            and tokens[0].startswith("$")
            and not (raw and raw[0] in ("&", "."))
        ):
            tokens, dynamic = _powershell_statement(tokens, dynamic)
            if tokens:
                stripped, more = strip_wrappers(tokens)
                dynamic = dynamic[len(tokens) - len(stripped) :]
                tokens = stripped
                assignments.extend(more)
        if not tokens:
            return None
        head = basename(tokens[0])
        if any(_is_workdir_flag(raw, index) for index in range(len(raw) - len(tokens))):
            steps = [*steps, (shellscope.STEP_UNKNOWN, "")]
        if any(key == "CDPATH" for key, _ in assignments):
            steps = [*steps, (shellscope.STEP_UNKNOWN, "")]
        parsed_command = ParsedCommand(
            argv=tuple(tokens),
            raw=part.strip(),
            nested_depth=item.depth,
            from_substitution=item.from_substitution,
            env_assignments=tuple(assignments),
            dynamic=tuple(dynamic),
            steps=tuple(steps),
            pipeline=self.pipelines,
            heredocs=tuple(doc.body for doc in docs),
        )
        kind = shellscope.STEP_SURE
        if conditional or (raw and raw[0].lower() in _LEADING_KEYWORDS):
            kind = shellscope.STEP_MAYBE
        step = shellscope.directory_step(list(tokens), list(dynamic), kind=kind, program=head)
        if step is not None:
            self.commands.append(parsed_command)
            return step
        if head in _INTERPRETER_PROGRAMS:
            self._parse_interpreter(parsed_command, head, item, steps, docs)
            return None
        if head in _INVOKE_EXPRESSION:
            self.commands.append(parsed_command)
            body = _invoke_expression_body(tokens)
            if body is None or any(dynamic[1:]):
                # Piped input or a string built from variables.
                self._unknown("INVOKE_EXPRESSION_INPUT_NOT_VISIBLE", is_code=item.is_code)
                return (shellscope.STEP_UNKNOWN, "")
            self._nest(
                body, item, dialect=DIALECT_POWERSHELL, steps=steps, variables=variables.child()
            )
            leaked = self._leaked_steps(body, DIALECT_POWERSHELL)
            return leaked[0] if len(leaked) == 1 else (
                (shellscope.STEP_UNKNOWN, "") if leaked else None
            )
        if head in _START_PROCESS:
            self.commands.append(parsed_command)
            body = _start_process_body(tokens)
            if body is None or body.startswith(("$", "(", "@")):
                self._unknown("START_PROCESS_TARGET_NOT_RESOLVED", is_code=item.is_code)
                return None
            if any(token.lower().startswith("-wo") for token in tokens):
                steps = [*steps, (shellscope.STEP_UNKNOWN, "")]
            # The argument list reaches the program as plain words.
            self._nest(body, item, dialect=DIALECT_BASH, steps=steps, variables=None)
            return None
        if _indirect_program(raw, tokens, current):
            self._unknown("INDIRECT_PROGRAM_NAME:%s" % tokens[0][:40], is_code=item.is_code)
            return None
        self.commands.append(parsed_command)
        if head in ("ssh", "wsl", "su", "eval"):
            for doc in docs:
                self._nest(doc.body, item, dialect=DIALECT_BASH, steps=steps, variables=None)
        return None

    def _parse_interpreter(
        self,
        command: ParsedCommand,
        head: str,
        item: _Pending,
        steps: list[shellscope.Step],
        docs: list[shellscope.Heredoc],
    ) -> None:
        self.commands.append(command)
        tokens, dynamic = list(command.argv), list(command.dynamic)
        if any(token.lower() in _WORKDIR_PARAMETERS for token in tokens[1:]):
            steps = [*steps, (shellscope.STEP_UNKNOWN, "")]
        if head in _POWERSHELL_PROGRAMS:
            body, reason = _powershell_body(tokens, dynamic)
            body_dialect = DIALECT_POWERSHELL
        else:
            body, reason = _interpreter_body(tokens), None
            body_dialect = DIALECT_BASH
        is_code = head in _CODE_PROGRAMS
        for doc in docs:
            if is_code:
                self._nest_code(doc.body, item, steps)
            else:
                self._nest(doc.body, item, dialect=body_dialect, steps=steps, variables=None)
        if body is None:
            if reason is None and _prints_information_only(tokens):
                return
            if reason is None and not item.is_code:
                self.opaque.append(command)
            self._unknown(reason or opaque_reason(command), is_code=item.is_code)
            return
        if is_code:
            self._nest_code(body, item, steps)
            return
        self._nest(body, item, dialect=body_dialect, steps=steps, variables=None)

    def _nest_code(
        self, code: str, item: _Pending, steps: list[shellscope.Step]
    ) -> None:
        """Queue what a program text might run.

        The program may change directory before it runs a command, so the
        directory of anything found in it is unknown if it says so.
        """
        if re.search(r"chdir|\bcwd\b|workingdirectory", code, re.IGNORECASE):
            steps = [*steps, (shellscope.STEP_UNKNOWN, "")]
        self._nest(
            code,
            item,
            dialect=DIALECT_BASH,
            steps=steps,
            variables=None,
            is_code=True,
            is_guess=True,
        )
        literals, complete = shellscope.code_commands(code)
        if not complete:
            self.unknown_reasons.append("CODE_NOT_FULLY_SCANNED")
            self.truncated = True
        for literal in literals:
            self._nest(
                literal, item, dialect=DIALECT_BASH, steps=steps, variables=None, is_code=True
            )


_GIT_HEADS = frozenset({"git", "git.exe", "git.cmd"})


def _is_workdir_flag(raw: list[str], index: int) -> bool:
    """``env -C dir`` / ``sudo -D dir``: the wrapper changes the directory."""
    token = raw[index]
    return token in ("-C", "-D", "--chdir") or token.startswith(("--chdir=", "--directory="))


def _prints_information_only(tokens: list[str]) -> bool:
    """``node --version``, ``python -V``: the interpreter runs no program."""
    if len(tokens) != 2:
        return False
    return tokens[1] in ("--version", "-V", "--help") or (
        tokens[1] == "-v" and basename(tokens[0]) in ("node", "node.exe", "php")
    )
