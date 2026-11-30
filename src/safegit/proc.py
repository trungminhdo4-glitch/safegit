"""Bounded child processes whose whole process tree ends with the timeout.

``subprocess.run(timeout=...)`` kills only the direct child and then waits for
its output pipes.  A git clean filter, textconv or hook that git started keeps
those pipes open, so on Windows the call returns when *that* process ends: the
guard then outlives the host's hook timeout, which Claude Code treats as "not
blocked".  Here the tree is killed and the pipes are abandoned instead.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections.abc import Sequence
from typing import IO, Any

KILL_GRACE_SECONDS = 0.5
MAX_CAPTURE_BYTES = 16_000_000

_JOB_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_JOB_EXTENDED_LIMIT_INFORMATION = 9


class TreeProcess:
    """A ``Popen`` that can be ended together with everything it started."""

    def __init__(self, command: Sequence[str], **kwargs: Any) -> None:
        if os.name != "nt":
            kwargs.setdefault("start_new_session", True)
        self._job: int | None = None
        self.popen: subprocess.Popen[bytes] = subprocess.Popen(command, **kwargs)
        if os.name == "nt":
            self._job = _assign_job(self.popen)

    def kill_tree(self) -> None:
        if os.name == "nt":
            if self._job is not None:
                _terminate_job(self._job)
        else:
            try:
                os.killpg(self.popen.pid, signal.SIGKILL)  # type: ignore[attr-defined,unused-ignore]
            except (OSError, AttributeError):
                pass
        try:
            self.popen.kill()
        except OSError:
            pass
        try:
            self.popen.wait(KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass

    def close(self) -> None:
        if self._job is not None:
            _close_handle(self._job)
            self._job = None


def run_bounded(
    command: Sequence[str],
    *,
    cwd: str | None,
    env: dict[str, str] | None,
    timeout: float,
    input_text: str | None = None,
) -> tuple[int, str, str]:
    """Run ``command`` and return ``(code, stdout, stderr)`` within ``timeout``.

    Raises :class:`subprocess.TimeoutExpired` (after killing the tree) and lets
    ``OSError`` from process creation through.
    """
    deadline = time.monotonic() + timeout
    process = TreeProcess(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL if input_text is None else subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    popen = process.popen
    captured: tuple[list[bytes], list[bytes]] = ([], [])
    threads = []
    for stream, sink in ((popen.stdout, captured[0]), (popen.stderr, captured[1])):
        assert stream is not None
        thread = threading.Thread(target=_drain, args=(stream, sink), daemon=True)
        thread.start()
        threads.append(thread)
    if input_text is not None:
        assert popen.stdin is not None
        threading.Thread(
            target=_feed, args=(popen.stdin, input_text.encode("utf-8")), daemon=True
        ).start()
    try:
        code = popen.wait(max(deadline - time.monotonic(), 0.01))
        for thread in threads:
            thread.join(max(deadline - time.monotonic(), 0.05))
            if thread.is_alive():
                raise subprocess.TimeoutExpired(list(command), timeout)
    except subprocess.TimeoutExpired:
        process.kill_tree()
        raise
    finally:
        process.close()
    stdout, stderr = (
        b"".join(chunks).decode("utf-8", "replace").replace("\r\n", "\n") for chunks in captured
    )
    return code, stdout, stderr


def _drain(stream: IO[bytes], sink: list[bytes]) -> None:
    size = 0
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            size += len(chunk)
            # Keep reading past the cap: a full pipe would block the child.
            if size <= MAX_CAPTURE_BYTES:
                sink.append(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _feed(stream: IO[bytes], data: bytes) -> None:
    try:
        stream.write(data)
        stream.close()
    except (OSError, ValueError):
        pass


def _kernel32() -> Any:
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint,
    ]
    return kernel32


def _assign_job(popen: Any) -> int | None:
    """Put a new process into a job object (best effort, None when unavailable)."""
    try:
        import ctypes

        class _Basic(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class _Extended(ctypes.Structure):
            _fields_ = [
                ("Basic", _Basic),
                ("IoInfo", ctypes.c_uint64 * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = _kernel32()
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _Extended()
        info.Basic.LimitFlags = _JOB_LIMIT_KILL_ON_JOB_CLOSE
        kernel32.SetInformationJobObject(
            job, _JOB_EXTENDED_LIMIT_INFORMATION, ctypes.byref(info), ctypes.sizeof(info)
        )
        handle = int(popen._handle)
        if not kernel32.AssignProcessToJobObject(job, handle):
            kernel32.CloseHandle(job)
            return None
        return int(job)
    except (OSError, AttributeError, ImportError, ValueError):
        return None


def _terminate_job(job: int) -> None:
    try:
        _kernel32().TerminateJobObject(job, 1)
    except (OSError, AttributeError):
        pass


def _close_handle(handle: int) -> None:
    try:
        _kernel32().CloseHandle(handle)
    except (OSError, AttributeError):
        pass
