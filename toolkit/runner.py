"""Bounded subprocess execution for trusted, fixed adapter commands.

The caller owns the private working directory and executable configuration. Raw
output stays in bounded memory; callbacks receive only redacted snapshots. POSIX
uses a new session/process group. Windows uses psutil descendant tracking and
suspension before termination: the harmless descendant cases are tested, but this
is not a Windows sandbox against a program deliberately detaching before discovery.
Real Kali process-group execution must be verified on Linux before scanning.
"""

import os
import queue
import re
import signal
import stat
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import psutil

from toolkit.contracts import CommandSpec

_CHUNK_BYTES = 4096
_POLL_SECONDS = 0.025
_EOF = object()
_READ_ERROR = object()
_REDACTED = "[REDACTED]"
_SENSITIVE_FIELD = re.compile(
    r"(?im)(\b(?:proxy-authorization|authorization|set-cookie|cookie|"
    r"password|passwd|pwd|secret|(?:access[_-]?|refresh[_-]?)?token|"
    r"api[_-]?key|session(?:id|_id)?)\b[ \t]*(?:[:=]|[ \t])[ \t]*)[^\r\n]*"
)
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)[ \t]+[^\s,;]+")
_URL_CREDENTIALS = re.compile(r"(?i)(https?://)[^/\s:@]+:[^@\s]+@")


@dataclass(frozen=True, slots=True)
class RunOutcome:
    state: str
    exit_code: int | None
    output: str
    partial: bool
    reason: str | None
    pid: int | None
    cleanup_confirmed: bool = True


def _partial_secret_suffix(text: str, secret: str) -> int:
    """Length of a truncated value at the end, using a linear prefix matcher."""
    prefix = [0] * len(secret)
    matched = 0
    for index in range(1, len(secret)):
        while matched and secret[index] != secret[matched]:
            matched = prefix[matched - 1]
        if secret[index] == secret[matched]:
            matched += 1
        prefix[index] = matched
    matched = 0
    for character in text[-(len(secret) - 1) :] if len(secret) > 1 else "":
        while matched and character != secret[matched]:
            matched = prefix[matched - 1]
        if character == secret[matched]:
            matched += 1
    return matched


def redact_text(text: str, secret_values: tuple[str, ...] = ()) -> str:
    """Redact known values and sensitive fields, including a truncated final secret.

    Sensitive fields consume the rest of their line intentionally. Unknown tool
    formats require adapter-specific redaction before they can be trusted.
    """
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    values = {value.replace("\r\n", "\n").replace("\r", "\n") for value in secret_values}
    for secret in sorted(values - {""}, key=len, reverse=True):
        text = text.replace(secret, _REDACTED)
        # An interrupted/flood-limited stream may end halfway through a value.
        pending = _partial_secret_suffix(text, secret)
        if pending:
            text = text[:-pending] + _REDACTED
    text = _SENSITIVE_FIELD.sub(lambda match: match.group(1) + _REDACTED, text)
    text = _BEARER.sub(lambda match: match.group(1) + " " + _REDACTED, text)
    return _URL_CREDENTIALS.sub(lambda match: match.group(1) + _REDACTED + "@", text)


def _limited_text(text: str, limit: int) -> str:
    return text.encode("utf-8")[:limit].decode("utf-8", errors="ignore")


def _snapshot(raw: bytearray, spec: CommandSpec, *, final: bool) -> str:
    text = raw.decode("utf-8", errors="replace")
    if not final:
        # Complete lines stop a chunk boundary from revealing part of a secret.
        # Multiline known secrets require holding the whole bounded snapshot.
        if any("\n" in value or "\r" in value for value in spec.secret_values):
            return ""
        end = text.rfind("\n") + 1
        text = text[:end]
    return _limited_text(redact_text(text, spec.secret_values), spec.max_output_bytes)


def _alive(process: psutil.Process) -> bool:
    try:
        return process.is_running() and process.status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False
    except psutil.Error:
        # AccessDenied is unknown, never evidence that a process has stopped.
        return True


def _posix_group_members(group_id: int) -> dict[int, psutil.Process]:
    members = {}
    for process in psutil.process_iter():
        try:
            if os.getpgid(process.pid) == group_id:
                members[process.pid] = process
        except (ProcessLookupError, psutil.NoSuchProcess):
            continue
    return members


def _wait_dead(processes: list[psutil.Process], timeout: float) -> list[psutil.Process]:
    # psutil.wait_procs can reap a child belonging to our Popen and hide its exit
    # status. Also retain the POSIX group leader until all group signals finish,
    # so its PID cannot be reused for an unrelated process group during cleanup.
    deadline = time.monotonic() + timeout
    while True:
        remaining = [process for process in processes if _alive(process)]
        if not remaining or time.monotonic() >= deadline:
            return remaining
        time.sleep(_POLL_SECONDS)


def _exit_code(process: subprocess.Popen) -> int | None:
    if os.name == "posix" and hasattr(os, "WNOWAIT"):
        try:
            info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return process.poll()
        if info is None:
            return None
        return info.si_status if info.si_code == os.CLD_EXITED else -info.si_status
    return process.poll()


def _remember_descendants(root: psutil.Process, known: dict[int, psutil.Process]) -> None:
    try:
        for child in root.children(recursive=True):
            known[child.pid] = child
    except psutil.NoSuchProcess:
        return


def _terminate_tree(
    root: psutil.Process, known: dict[int, psutil.Process], *, process_group: bool
) -> bool:
    """Terminate tracked identities, never arbitrary current occupants of a PID."""
    discovery_confirmed = True
    try:
        _remember_descendants(root, known)
    except psutil.Error:
        discovery_confirmed = False
    if process_group and os.name == "posix":
        try:
            known.update(_posix_group_members(root.pid))
            known.pop(root.pid, None)
        except (OSError, psutil.Error):
            discovery_confirmed = False
    if os.name == "nt":
        # Freeze the parent first, then discovered children, reducing the spawn
        # race while collecting a second generation of descendants.
        for process in [root, *known.values()]:
            try:
                process.suspend()
            except psutil.Error:
                pass
        try:
            _remember_descendants(root, known)
        except psutil.Error:
            discovery_confirmed = False
    if process_group and os.name == "posix":
        try:
            os.killpg(root.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
    processes = [*reversed(list(known.values())), root]
    for process in processes:
        try:
            process.terminate()
        except psutil.Error:
            pass
    remaining = _wait_dead(processes, timeout=0.25)
    if process_group and os.name == "posix":
        try:
            os.killpg(root.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for process in remaining:
        try:
            process.kill()
        except psutil.Error:
            pass
    _wait_dead(remaining, timeout=1)
    if process_group and os.name == "posix":
        try:
            # Catch descendants reparented after their immediate parent exited.
            group_stopped = not any(
                _alive(item) for item in _posix_group_members(root.pid).values()
            )
            discovery_confirmed = discovery_confirmed and group_stopped
        except (OSError, psutil.Error):
            discovery_confirmed = False
    return discovery_confirmed and not any(_alive(process) for process in processes)


def terminate_owned_process(pid: int, created_at: float) -> bool:
    """Recover an owned process only when its saved identity still matches.

    The caller must obtain both identity values from on_start. A reused PID or
    an unavailable identity fails closed. Group termination additionally requires
    the original process to still be a POSIX session and process-group leader.
    """
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return False
    try:
        root = psutil.Process(pid)
        if root.create_time() != created_at:
            return False
        group = os.name == "posix" and os.getpgid(pid) == pid and os.getsid(pid) == pid
        return _terminate_tree(root, {}, process_group=group)
    except (psutil.Error, ProcessLookupError, PermissionError):
        return False


def _validate_locations(spec: CommandSpec, work_dir: Path) -> str | None:
    if not spec.executable.is_absolute() or not spec.executable.is_file():
        return "The configured executable is unavailable."
    if not work_dir.is_absolute() or not work_dir.is_dir() or work_dir.is_symlink():
        return "An existing private application working directory is required."
    if work_dir.resolve() != work_dir.absolute():
        return "Working directories must not contain symbolic-link traversal."
    if os.name == "posix":
        directory_stat = work_dir.stat()
        if os.geteuid() == 0:
            return "Command execution requires an unprivileged account."
        if directory_stat.st_uid != os.geteuid() or directory_stat.st_mode & 0o022:
            return "The working directory must be private to the application account."
        if not spec.executable.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
            return "The configured executable is not executable."
    return None


def _environment() -> dict[str, str]:
    # Do not pass the web/worker environment's secrets to command processes.
    environment = {
        key: os.environ[key]
        for key in ("SystemRoot", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL")
        if key in os.environ
    }
    if os.name == "posix":
        environment["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    elif "SystemRoot" in environment:
        environment["PATH"] = str(Path(environment["SystemRoot"]) / "System32")
    environment["PYTHONUNBUFFERED"] = "1"
    return environment


def _read_pipe(pipe, channel: queue.Queue, stop: threading.Event) -> None:
    def send(item):
        while not stop.is_set():
            try:
                channel.put(item, timeout=_POLL_SECONDS)
                return
            except queue.Full:
                continue

    try:
        while not stop.is_set():
            chunk = pipe.read(_CHUNK_BYTES)
            if not chunk:
                send(_EOF)
                return
            send(chunk)
    except (OSError, ValueError):
        send(_READ_ERROR)


def _never_cancel() -> bool:
    return False


def _ignore_output(_snapshot: str) -> None:
    pass


def _ignore_start(_pid: int, _created_at: float) -> None:
    pass


def run_command(
    spec: CommandSpec,
    work_dir: Path,
    should_cancel: Callable[[], bool] = _never_cancel,
    on_output: Callable[[str], None] = _ignore_output,
    on_start: Callable[[int, float], None] = _ignore_start,
) -> RunOutcome:
    """Execute a fixed command with no shell; contain runtime, output and children."""
    try:
        reason = _validate_locations(spec, work_dir)
        if reason:
            return RunOutcome("failed", None, "", True, reason, None)
        if should_cancel():
            return RunOutcome("cancelled", None, "", True, "Cancellation requested.", None)
    except (OSError, ValueError):
        return RunOutcome("failed", None, "", True, "Execution preconditions failed.", None)
    except Exception:
        return RunOutcome("failed", None, "", True, "Cancellation state unavailable.", None)

    try:
        process = subprocess.Popen(
            [str(spec.executable), *spec.arguments],
            cwd=work_dir,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            bufsize=0,
            env=_environment(),
            start_new_session=os.name == "posix",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except (OSError, ValueError):
        return RunOutcome("failed", None, "", True, "Executable could not be started.", None)

    raw = bytearray()
    known: dict[int, psutil.Process] = {}
    root = None
    state, reason = "failed", "Execution identity could not be verified."
    channel: queue.Queue = queue.Queue(maxsize=8)
    stop = threading.Event()
    reader = threading.Thread(target=_read_pipe, args=(process.stdout, channel, stop), daemon=True)
    reader.start()
    last_snapshot = ""
    last_published = 0.0
    deadline = time.monotonic() + spec.timeout_seconds
    eof = False
    observer_failed = False
    cleanup_confirmed = True

    try:
        root = psutil.Process(process.pid)
        created_at = root.create_time()
        on_start(process.pid, created_at)
        while True:
            _remember_descendants(root, known)
            if should_cancel():
                state, reason = "cancelled", "Cancellation requested."
                break
            if time.monotonic() >= deadline:
                state, reason = "timed_out", "Runtime limit exceeded."
                break
            try:
                item = channel.get(timeout=_POLL_SECONDS)
            except queue.Empty:
                item = None
            if item is _READ_ERROR:
                state, reason = "failed", "Command output could not be read."
                break
            if item is _EOF:
                eof = True
            elif isinstance(item, bytes):
                remaining = spec.max_output_bytes - len(raw)
                raw.extend(item[:remaining])
                if len(item) > remaining:
                    state, reason = "failed", "Output limit exceeded."
                    break
            now = time.monotonic()
            if now - last_published >= 0.1:
                snapshot = _snapshot(raw, spec, final=False)
                if snapshot != last_snapshot:
                    on_output(snapshot)
                    last_snapshot = snapshot
                    last_published = now
            exit_code = _exit_code(process)
            if exit_code is not None:
                if any(_alive(child) for child in known.values()):
                    state, reason = "failed", "Executable exited while descendants remained."
                    break
                if eof:
                    state = "completed" if exit_code == 0 else "failed"
                    reason = None if exit_code == 0 else "Command exited with a nonzero status."
                    break
    except Exception:
        state, reason = "failed", "Execution tracking or observer failed."
        observer_failed = True
    finally:
        if root is not None:
            if os.name == "posix":
                try:
                    known.update(_posix_group_members(process.pid))
                    known.pop(process.pid, None)
                    if state == "completed" and any(_alive(child) for child in known.values()):
                        state, reason = "failed", "Executable exited while descendants remained."
                except (OSError, psutil.Error):
                    state, reason = "failed", "Process-group membership could not be confirmed."
                    cleanup_confirmed = False
            if (
                os.name == "posix"
                or state != "completed"
                or any(_alive(child) for child in known.values())
            ):
                try:
                    tree_stopped = _terminate_tree(root, known, process_group=os.name == "posix")
                    cleanup_confirmed = cleanup_confirmed and tree_stopped
                except (OSError, psutil.Error):
                    cleanup_confirmed = False
                if not cleanup_confirmed:
                    state, reason = "failed", "Process-tree termination could not be confirmed."
        else:
            cleanup_confirmed = False
            if process.poll() is None:
                process.kill()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            state, reason = "failed", "Process termination could not be confirmed."
            cleanup_confirmed = False
        # Preserve already-emitted partial output without blocking on a pipe
        # inherited by a descendant. Nothing is written to a raw-output file.
        drain_deadline = time.monotonic() + 0.3
        while not eof and time.monotonic() < drain_deadline:
            try:
                item = channel.get(timeout=_POLL_SECONDS)
            except queue.Empty:
                if not reader.is_alive():
                    break
                continue
            if item is _EOF or item is _READ_ERROR:
                eof = True
            elif isinstance(item, bytes):
                raw.extend(item[: max(0, spec.max_output_bytes - len(raw))])
        stop.set()
        reader.join(timeout=0.2)
        process.stdout.close()

    output = _snapshot(raw, spec, final=True)
    if output != last_snapshot and not observer_failed:
        try:
            on_output(output)
        except Exception:
            state, reason = "failed", "Output observer failed."
    return RunOutcome(
        state,
        process.returncode,
        output,
        state != "completed",
        reason,
        process.pid,
        cleanup_confirmed,
    )
