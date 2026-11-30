"""What a command string runs, where it runs it, and what text it executes.

This parser understands more than :mod:`safegit.shellparse` - directory changes,
variables, here-documents, program literals - but it still approximates a shell.
Outside the plain grammar (:mod:`safegit.plain`) its results may therefore only
*add* findings.
"""

from __future__ import annotations

import dataclasses
import re

from . import plain, shellscope
from .shellparse import (
    _INTERPRETER_PROGRAMS,
    _INVOKE_EXPRESSION,
    _LEADING_KEYWORDS,
    _POWERSHELL_PROGRAMS,
    _START_PROCESS,
    DIALECT_BASH,
    DIALECT_POWERSHELL,
    MAX_COMMAND_CHARS,
    MAX_NESTING_DEPTH,
    MAX_SEGMENTS,
    OPERATORS,
    ParsedCommand,
    ParseResult,
    _indirect_program,
    _interpreter_body,
    _invoke_expression_body,
    _powershell_body,
    _powershell_statement,
    _start_process_body,
    basename,
    strip_wrappers,
    tokenize,
    tokenize_marked,
)


# Windows spells the same shells with an extension.
_INTERPRETERS = _INTERPRETER_PROGRAMS | {"bash.exe", "sh.exe", "zsh.exe", "dash.exe", "python3.exe"}
_SHELLS_EXE = {"bash.exe": "bash", "sh.exe": "sh", "zsh.exe": "zsh", "dash.exe": "dash"}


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
        shellscope.check_deadline(index)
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
    {"python", "python3", "python.exe", "python3.exe", "node", "node.exe", "perl", "ruby", "php"}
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


_RUNNERS = frozenset("coproc winpty busybox flock script & start unbuffer catchsegv".split())
_PYTHON_VERSION = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|py)(?:\.exe)?$")


def _program_name(token: str) -> str:
    """The program a word starts, whatever spelling it uses."""
    name = basename(token)
    plain_name = token.replace("\\", "").lstrip("&{(").lower()
    for candidate in (name, plain_name):
        bare = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", candidate)
        if bare == "git":
            return "git"
        if bare in ("bash", "sh", "zsh", "dash", "ksh", "eval"):
            return bare
        if _PYTHON_VERSION.match(candidate):
            return "python"
    if name in ("awk", "gawk", "mawk"):
        return "perl"  # a program text with system("...") in it
    return name


def _without_prefix(
    tokens: list[str], dynamic: list[bool]
) -> tuple[list[str], list[bool]]:
    """Drop what may stand before a command: redirections, a case pattern."""
    while tokens:
        if re.match(r"^\d*(?:&>|[<>])", tokens[0]):
            drop = 2 if re.match(r"^\d*(?:&>>?|[<>]{1,2}[|&]?)$", tokens[0]) else 1
        elif tokens[0].endswith(")") and "(" not in tokens[0] and len(tokens) > 1:
            drop = 1
        elif tokens[0] == "case" and "in" in tokens[:6]:
            drop = tokens.index("in") + 1
        elif tokens[0] in ("in", "function") or tokens[0].lower() in _LEADING_KEYWORDS:
            drop = 1
        elif basename(tokens[0]) in _RUNNERS and len(tokens) > 1:
            drop = 1
            while drop < len(tokens) - 1 and (
                tokens[drop].startswith(("-", "/")) or _is_operand(tokens, drop)
            ):
                drop += 1
        elif tokens[0].startswith("[") and tokens[0].endswith("]") and len(tokens) > 3:
            drop = 1
        elif re.match(r"^\[[\w.]+\]\$\w+$", tokens[0]) and len(tokens) > 2 and tokens[1] == "=":
            drop = 2
        else:
            return tokens, dynamic
        tokens, dynamic = tokens[drop:], dynamic[drop:]
    return tokens, dynamic


def _is_operand(tokens: list[str], index: int) -> bool:
    """``flock FILE git ...``: an operand stands between runner and program."""
    return tokens[0] == "flock" and index == 1


_HERE_STRING = re.compile(r"@(['\"])[ \t]*\r?\n.*?\r?\n\1@", re.DOTALL)


def _without_here_strings(text: str) -> tuple[str, list[str]]:
    """PowerShell here-strings as plain words, plus what "..." ones run."""
    bodies: list[str] = []

    def replace(match: re.Match[str]) -> str:
        if match.group(1) == '"':
            bodies.append(match.group(0))
        return "HERESTRING"

    return _HERE_STRING.sub(replace, text), bodies


def from_plain(commands: list[plain.PlainCommand], dialect: str) -> ParseResult:
    """The exact reading of a plain text (see :mod:`safegit.plain`)."""
    parser = _Parser()
    parser.add_plain(commands, _Pending("", 0, False, dialect, [], None, 0))
    return parser._drain()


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

    def add_plain(self, commands: list[plain.PlainCommand], item: _Pending) -> None:
        steps = list(item.steps)
        for command in commands:
            if command.before not in ("&&", "|"):
                steps = shellscope.loosen(steps)
            if command.before != "|":
                self.pipelines += 1
            raw = list(command.argv)
            tokens, assignments = strip_wrappers(raw)
            if not tokens:
                continue
            parsed = ParsedCommand(
                argv=tuple(tokens),
                raw=" ".join(raw),
                nested_depth=item.depth,
                env_assignments=tuple(assignments),
                dynamic=(False,) * len(tokens),
                steps=tuple(steps),
                pipeline=self.pipelines,
                heredocs=command.heredocs,
                outputs=command.outputs,
            )
            head = basename(tokens[0])
            # A wrapper ("timeout 5 cd x") runs a child: nothing changes here.
            step = shellscope.directory_step(
                tokens, [False] * len(tokens), kind=shellscope.STEP_SURE, program=head
            )
            if step is not None and len(tokens) == len(raw):
                self.commands.append(parsed)
                if command.before == "||" or command.before == "|":
                    step = shellscope.loosen([step])[0]
                steps.append(step)
                continue
            inner = plain.shell_body(tokens)
            if inner is not None:
                self.commands.append(parsed)
                body = plain.recognise(inner, DIALECT_BASH)
                assert body is not None  # recognise() checked it
                self.add_plain(
                    body,
                    _Pending("", item.depth + 1, False, DIALECT_BASH, steps, None, 0),
                )
                self.pipelines += 1
            elif head in _INTERPRETERS:
                self._parse_interpreter(
                    parsed,
                    head,
                    item,
                    steps,
                    [shellscope.Heredoc(0, text, False) for text in command.heredocs],
                )
            else:
                self.commands.append(parsed)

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
        if not powershell:
            text = text.replace("\\\n", "")
        if not powershell and not item.is_code:
            text, heredocs = shellscope.extract_heredocs(text)
        if powershell and "@" in text:
            text, bodies = _without_here_strings(text)
            for body in bodies:
                for span in shellscope.find_spans(body.replace("'", " "), powershell=True):
                    self._nest(
                        span.body,
                        item,
                        dialect=item.dialect,
                        steps=item.steps,
                        variables=None,
                        from_substitution=True,
                    )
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
                    steps = shellscope.loosen(steps)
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
            if head in _INTERPRETERS:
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
        tokens, dynamic = _without_prefix(tokens, dynamic)
        if not tokens:
            return None
        head = _program_name(tokens[0])
        if head != basename(tokens[0]):
            tokens = [head, *tokens[1:]]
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
        if head in _INTERPRETERS:
            self._parse_interpreter(parsed_command, head, item, steps, docs)
            return None
        if head in ("eval", "trap", "return", "exec") and len(tokens) > 1:
            # Their operands run in this very shell.
            words = tokens[1:] if head != "trap" else tokens[1:2]
            self._nest(
                " ".join(words), item, dialect=current, steps=steps, variables=None
            )
        if head == "find":
            for index, token in enumerate(tokens):
                if token in ("-exec", "-execdir", "-ok", "-okdir"):
                    self._nest(
                        " ".join(tokens[index + 1 :]).replace("{}", "FOUND"),
                        item,
                        dialect=current,
                        steps=[*steps, (shellscope.STEP_UNKNOWN, "")],
                        variables=None,
                    )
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
