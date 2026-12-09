"""Ephemeral SSH password-authentication laboratory with memory-only credentials.

Run only through lab_runner after unshare. The system Python supplies the fixed
installed Paramiko package. No session, forwarding, exec, shell or SFTP channel
is accepted. Only the sanitized hydra.json envelope may reach the filesystem.
"""

import hashlib
import hmac
import importlib.util
import json
import logging
import os
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from . import lab_runner as lab
else:
    import lab_runner as lab

HYDRA = "/usr/bin/hydra"
PYTHON = "/usr/bin/python3"
PARAMIKO = "/usr/lib/python3/dist-packages/paramiko/__init__.py"
VERSION = "9.5"
USERNAME = "toolkit-lab"
PORTS = {"success": 18022, "exhausted": 18023}
OUTPUT_NAME = "hydra.json"
OUTPUT_LIMIT = 1_048_576
CANDIDATE_COUNT = 3
AUTH_HARD_LIMIT = 6
PROCESS_TIMEOUT = 55
AUTH_DELAY = 0
REDACTED = "[REDACTED]"
SENSITIVE_FIELD = re.compile(
    r"(?im)(\b(?:proxy-authorization|authorization|set-cookie|cookie|"
    r"password|passwd|pwd|secret|(?:access[_-]?|refresh[_-]?)?token|"
    r"api[_-]?key|session(?:id|_id)?)\b[ \t]*(?:[:=]|[ \t])[ \t]*)[^\r\n]*"
)


def _trusted_path(name, *, executable=False):
    path = Path(name).resolve(strict=True)
    for installed in (path, *path.parents):
        metadata = installed.stat()
        # Namespace mapping makes host-root files appear as unmapped UID65534.
        if (
            metadata.st_uid == os.geteuid()
            or metadata.st_mode & 0o022
            or os.access(installed, os.W_OK)
        ):
            raise lab.LabError("The fixed SSH laboratory installation must not be user-writable.")
    if not path.is_file() or (executable and not path.stat().st_mode & 0o111):
        raise lab.LabError("The fixed SSH laboratory dependency is unavailable.")


def _paramiko():
    _trusted_path(PYTHON, executable=True)
    _trusted_path(PARAMIKO)
    spec = importlib.util.find_spec("paramiko")
    if (
        spec is None
        or spec.origin is None
        or Path(spec.origin).resolve() != Path(PARAMIKO).resolve()
    ):
        raise lab.LabError("The fixed system Paramiko installation is required.")
    import paramiko

    if paramiko.__version__ != "3.4.0":
        raise lab.LabError("The verified system Paramiko version is required.")
    # SSH implementation diagnostics must never emit authentication material.
    logging.getLogger("paramiko").setLevel(logging.CRITICAL + 1)
    logging.getLogger("toolkit_lab_paramiko").disabled = True
    return paramiko


def create_credentials(scenario):
    if scenario not in PORTS:
        raise lab.LabError("Only the fixed SSH laboratory scenarios are permitted.")
    values = set()
    while len(values) < 4:
        values.add(secrets.token_urlsafe(32))
    values = tuple(values)
    candidates = values[:CANDIDATE_COUNT]
    return candidates, candidates[1] if scenario == "success" else values[3]


class AuthenticationAudit:
    def __init__(self, candidates, accepted_secret, delay=0):
        self.candidates = candidates
        self.accepted_secret = accepted_secret
        self.delay = delay
        self.rows = []
        self.violation = False
        self.lock = threading.Lock()

    def attempt(self, username, value):
        with self.lock:
            if len(self.rows) >= AUTH_HARD_LIMIT:
                self.violation = True
                return False
            index = next(
                (
                    i + 1
                    for i, candidate in enumerate(self.candidates)
                    if hmac.compare_digest(candidate.encode(), value.encode())
                ),
                0,
            )
            if username != USERNAME or not index:
                self.violation = True
            accepted = username == USERNAME and hmac.compare_digest(
                value.encode(), self.accepted_secret.encode()
            )
            self.rows.append(
                {
                    "username": USERNAME if username == USERNAME else "invalid",
                    "candidate_index": index,
                    "accepted": accepted,
                }
            )
        if self.delay:
            time.sleep(self.delay)
        return accepted

    def reset(self):
        with self.lock:
            self.rows.clear()
            self.violation = False


def _server_interface(paramiko, audit):
    class PasswordOnly(paramiko.ServerInterface):
        def get_allowed_auths(self, username):
            return "password"

        def check_auth_password(self, username, password):
            accepted = audit.attempt(username, password)
            return paramiko.AUTH_SUCCESSFUL if accepted else paramiko.AUTH_FAILED

        def check_auth_none(self, username):
            return paramiko.AUTH_FAILED

        def check_auth_publickey(self, username, key):
            return paramiko.AUTH_FAILED

        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_direct_tcpip_request(self, chanid, origin, destination):
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_global_request(self, kind, msg):
            return False

        def check_channel_pty_request(self, *args):
            return False

        def check_channel_shell_request(self, channel):
            return False

        def check_channel_exec_request(self, channel, command):
            return False

        def check_channel_subsystem_request(self, channel, name):
            return False

    return PasswordOnly()


class SSHService:
    def __init__(self, port, candidates, accepted_secret, auth_delay=0):
        if port not in PORTS.values():
            raise lab.LabError("Only the fixed SSH laboratory ports are permitted.")
        self.paramiko = _paramiko()
        self.audit = AuthenticationAudit(candidates, accepted_secret, auth_delay)
        self.key = self.paramiko.RSAKey.generate(2048)
        self.stop = threading.Event()
        self.transports = []
        self.threads = []
        self.lock = threading.Lock()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind((lab.HOST, port))
            self.listener.listen(4)
            self.listener.settimeout(0.1)
            self.acceptor = threading.Thread(target=self._accept, daemon=True)
            self.acceptor.start()
        except Exception:
            self.listener.close()
            raise

    def _accept(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if len(self.threads) >= 12:
                self.audit.violation = True
                connection.close()
                continue
            thread = threading.Thread(target=self._connection, args=(connection,), daemon=True)
            self.threads.append(thread)
            thread.start()

    def _connection(self, connection):
        transport = None
        try:
            connection.settimeout(3)
            transport = self.paramiko.Transport(connection)
            transport.set_log_channel("toolkit_lab_paramiko")
            transport.local_version = "SSH-2.0-ToolkitLab"
            transport.banner_timeout = 3
            transport.auth_timeout = 3
            transport.add_server_key(self.key)
            with self.lock:
                self.transports.append(transport)
            transport.start_server(server=_server_interface(self.paramiko, self.audit))
            while transport.is_active() and not self.stop.wait(0.05):
                pass
        except (OSError, EOFError, self.paramiko.SSHException):
            pass  # Client disconnects and rejected authentication are expected.
        finally:
            if transport is not None:
                transport.close()
            connection.close()

    def close(self):
        self.stop.set()
        self.listener.close()
        self.acceptor.join(timeout=2)
        with self.lock:
            for transport in self.transports:
                transport.close()
        for thread in self.threads:
            thread.join(timeout=4)
        if self.acceptor.is_alive() or any(thread.is_alive() for thread in self.threads):
            raise lab.LabError("The isolated SSH service cleanup could not be confirmed.")


@contextmanager
def ssh_service(port, candidates, accepted_secret, auth_delay=0):
    server = SSHService(port, candidates, accepted_secret, auth_delay)
    try:
        yield server
    finally:
        server.close()


def verify_service(server, port, accepted_secret):
    paramiko = server.paramiko
    for value, should_accept in ((secrets.token_urlsafe(32), False), (accepted_secret, True)):
        transport = None
        connection = socket.create_connection((lab.HOST, port), timeout=3)
        try:
            transport = paramiko.Transport(connection)
            transport.set_log_channel("toolkit_lab_paramiko")
            transport.start_client(timeout=3)
            if transport.get_remote_server_key() != server.key:
                raise lab.LabError("The dedicated SSH host identity could not be verified.")
            try:
                transport.auth_password(USERNAME, value, fallback=False)
                accepted = transport.is_authenticated()
            except paramiko.AuthenticationException:
                accepted = False
            if accepted != should_accept:
                raise lab.LabError("The SSH password-authentication control failed.")
            if accepted:
                try:
                    channel = transport.open_session(timeout=2)
                except paramiko.ChannelException:
                    channel = None
                if channel is not None:
                    channel.close()
                    raise lab.LabError("The laboratory must not permit SSH session channels.")
        finally:
            if transport is not None:
                transport.close()
            connection.close()
    server.audit.reset()
    return {"password_auth_verified": True, "session_channels_denied": True}


def redact_console(text, values, *, final=True):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for value in sorted(set(values), key=len, reverse=True):
        text = text.replace(value, REDACTED)
        if final:
            for length in range(len(value) - 1, 0, -1):
                if text.endswith(value[:length]):
                    text = text[:-length] + REDACTED
                    break
    # The neutral label also keeps the application's generic line redactor from
    # consuming the remainder of a one-line JSON envelope containing this log.
    text = re.sub(r"(?im)\b(?:password|passwd|pass)\s*:\s*[^\n]*", "credential: " + REDACTED, text)
    text = re.sub(r"(?i)\b(?:passwords?|passwd|pass)\b", "credential", text)
    text = SENSITIVE_FIELD.sub(lambda match: match.group(1) + REDACTED, text)
    text = re.sub(
        r"(?i)\b(Bearer|Basic)[ \t]+[^\s,;]+", lambda match: match.group(1) + " " + REDACTED, text
    )
    return re.sub(
        r"(?i)(https?://)[^/\s:@]+:[^@\s]+@", lambda match: match.group(1) + REDACTED + "@", text
    )


def _sanitize_json(value, values):
    if isinstance(value, dict):
        return {
            key: REDACTED
            if key.lower() in {"password", "passwd", "pass"}
            else _sanitize_json(item, values)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_json(item, values) for item in value]
    if isinstance(value, str):
        for secret in values:
            value = value.replace(secret, REDACTED)
    return value


def _canary_check(content, values):
    if any(value in content for value in values):
        raise lab.LabError("Sensitive SSH laboratory material could not be redacted.")


def hydra_arguments(port, candidate_fd, result_fd):
    if port not in PORTS.values():
        raise lab.LabError("Only fixed SSH laboratory ports are permitted.")
    return [
        HYDRA,
        "-l",
        USERNAME,
        "-P",
        f"/proc/self/fd/{candidate_fd}",
        "-t",
        "1",
        "-f",
        "-I",
        "-K",
        "-4",
        "-w",
        "3",
        "-W",
        "1",
        "-s",
        str(port),
        "-o",
        f"/proc/self/fd/{result_fd}",
        "-b",
        "jsonv1",
        lab.HOST,
        "ssh",
    ]


@contextmanager
def memory_files(directory, candidates):
    if not hasattr(os, "memfd_create"):
        raise lab.LabError("Linux anonymous memory files are required for SSH credentials.")
    descriptors = []
    pending = None
    try:
        candidate_fd = os.memfd_create("toolkit-candidates", os.MFD_CLOEXEC)
        descriptors.append(candidate_fd)
        os.write(candidate_fd, ("\n".join(candidates) + "\n").encode("ascii"))
        os.lseek(candidate_fd, 0, os.SEEK_SET)
        result_fd = os.memfd_create("toolkit-result", os.MFD_CLOEXEC)
        descriptors.append(result_fd)
        pending = tempfile.mkdtemp(prefix=".hydra-cwd-", dir=directory)
        cwd_fd = os.open(pending, os.O_RDONLY | os.O_DIRECTORY)
        descriptors.append(cwd_fd)
        os.rmdir(pending)
        pending = None
        yield candidate_fd, result_fd, cwd_fd
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
        if pending is not None:
            os.rmdir(pending)


def run_hydra(directory, port, candidates, accepted_secret, server=None):
    """Raw console and JSON remain bounded memory; stdout receives redacted lines."""
    _trusted_path(HYDRA, executable=True)
    values = (*candidates, accepted_secret)
    with memory_files(directory, candidates) as (candidate_fd, result_fd, cwd_fd):
        try:
            process = subprocess.Popen(
                hydra_arguments(port, candidate_fd, result_fd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                shell=False,
                cwd=f"/proc/self/fd/{cwd_fd}",
                pass_fds=(candidate_fd, result_fd, cwd_fd),
                env={**lab.ENVIRONMENT, "HOME": f"/proc/self/fd/{cwd_fd}"},
                bufsize=0,
            )
        except OSError as exc:
            raise lab.LabError("The fixed Hydra laboratory command could not start.") from exc
        output = bytearray()
        emitted = 0
        ended = False
        deadline = time.monotonic() + PROCESS_TIMEOUT
        try:
            while not ended or process.poll() is None:
                if time.monotonic() >= deadline:
                    raise lab.LabError("The fixed Hydra command exceeded its runtime limit.")
                if server is not None and server.audit.violation:
                    raise lab.LabError("SSH authentication exceeded the fixed laboratory scope.")
                if os.fstat(result_fd).st_size > OUTPUT_LIMIT:
                    raise lab.LabError("Hydra structured output exceeded its memory limit.")
                if not select.select([process.stdout], [], [], 0.1)[0]:
                    continue
                chunk = os.read(process.stdout.fileno(), 4096)
                if not chunk:
                    ended = True
                    continue
                if len(output) + len(chunk) > OUTPUT_LIMIT:
                    raise lab.LabError("Hydra console output exceeded its memory limit.")
                output.extend(chunk)
                complete = output.rfind(b"\n") + 1
                if complete > emitted:
                    clean = redact_console(
                        output[emitted:complete].decode("utf-8", errors="replace"),
                        values,
                        final=False,
                    )
                    _canary_check(clean, values)
                    sys.stdout.write(clean)
                    sys.stdout.flush()
                    emitted = complete
            os.lseek(result_fd, 0, os.SEEK_SET)
            raw_json = os.read(result_fd, OUTPUT_LIMIT + 1)
            if not raw_json or len(raw_json) > OUTPUT_LIMIT:
                raise lab.LabError("Hydra did not produce bounded memory-only JSON output.")
            console = output.decode("utf-8", errors="replace")
            return console, raw_json, process.returncode
        finally:
            try:
                if process.poll() is None:
                    process.terminate()  # Hydra's SIGTERM handler stops its children.
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
            except (OSError, subprocess.SubprocessError) as exc:
                raise lab.LabError("Hydra cleanup could not be confirmed.") from exc
            process.stdout.close()


def envelope(console, raw_json, exit_code, scenario, candidates, accepted_secret, audit):
    port = PORTS[scenario]
    try:
        structured = json.loads(raw_json.decode("utf-8"))
        generator = structured["generator"]
        results = structured["results"]
        summary = re.findall(
            r"(?m)^1 of 1 target (?:successfully )?completed, ([0-9]+) valid passwords? found\s*$",
            console,
        )
        successes = sum(row["accepted"] is True for row in audit)
        if (
            exit_code != 0
            or structured.get("success") is not True
            or structured.get("errormessages") != []
            or generator.get("software") != "Hydra"
            or generator.get("version") != "v" + VERSION
            or generator.get("server") != lab.HOST
            or generator.get("service") != "ssh"
            or generator.get("jsonoutputversion") != "1.00"
            or not isinstance(results, list)
            or len(results) != successes
            or structured.get("quantityfound") != successes
            or summary != [str(successes)]
            or not re.search(r"(?m)^Hydra \([^\n]+\) finished at [^\n]+$", console)
            or re.search(r"\[ERROR\]|timed out|Writing restore file", console, re.IGNORECASE)
            or not 1 <= len(audit) <= CANDIDATE_COUNT
            or successes not in {0, 1}
            or any(
                row["username"] != USERNAME or row["candidate_index"] not in {1, 2, 3}
                for row in audit
            )
            or [row["candidate_index"] for row in audit] != list(range(1, len(audit) + 1))
            or (successes == 0 and len(audit) != CANDIDATE_COUNT)
            or (successes and not audit[-1]["accepted"])
        ):
            raise ValueError
        for result in results:
            if (
                result.get("host") != lab.HOST
                or result.get("port") != port
                or result.get("service") != "ssh"
                or result.get("login") != USERNAME
                or not hmac.compare_digest(
                    result.get("password", "").encode(), accepted_secret.encode()
                )
            ):
                raise ValueError
        values = set((*candidates, accepted_secret))
        clean_console = redact_console(console, values)
        clean_json = json.dumps(_sanitize_json(structured, values), ensure_ascii=False)
        result = {
            "format": "hydra-lab-envelope-v1",
            "console": clean_console,
            "console_sha256": hashlib.sha256(clean_console.encode()).hexdigest(),
            "hydra": clean_json,
            "hydra_sha256": hashlib.sha256(clean_json.encode()).hexdigest(),
            "audit": audit,
            "completion": {
                "tool": "hydra",
                "tool_version": VERSION,
                "tool_exit_code": exit_code,
                "target": lab.HOST,
                "port": port,
                "scenario": scenario,
                "normal_end": True,
                "attempt_limit": CANDIDATE_COUNT,
                "attempts": len(audit),
                "successes": successes,
                "secret_redacted": True,
                "secret_values_checked": len(values),
                "canaries_absent": True,
            },
        }
        _canary_check(json.dumps(result), values)
        return result
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError) as exc:
        raise lab.LabError(
            "Hydra execution, structured result and server audit did not agree."
        ) from exc


def _publish(directory, result):
    content = json.dumps(result, ensure_ascii=False).encode("utf-8")
    if len(content) > OUTPUT_LIMIT:
        raise lab.LabError("The sanitized Hydra envelope exceeded its size limit.")
    descriptor, temporary = tempfile.mkstemp(
        prefix=".hydra-envelope-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, directory / OUTPUT_NAME)
    finally:
        os.unlink(temporary)


def run(evidence, scenario=None):
    try:
        directory = Path.cwd()
        metadata = directory.stat()
        if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise lab.LabError("The SSH laboratory working directory must be private.")
        output = directory / OUTPUT_NAME
        if output.exists() or output.is_symlink():
            raise lab.LabError("Refusing to replace existing SSH laboratory output.")
        selected = "success" if scenario is None else scenario
        candidates, accepted_secret = create_credentials(selected)
        port = PORTS[selected]
        evidence = {
            **evidence,
            "scope": {"kind": "ssh", "address": lab.HOST, "ports": [port], "username": USERNAME},
        }
        with ssh_service(port, candidates, accepted_secret) as server:
            verified = verify_service(server, port, accepted_secret)
            if scenario is not None:
                server.audit.delay = AUTH_DELAY
                print(json.dumps({"status": "LAB_READY", **evidence, **verified}), flush=True)
                console, raw_json, code = run_hydra(
                    directory, port, candidates, accepted_secret, server
                )
                with server.audit.lock:
                    if server.audit.violation:
                        raise lab.LabError("The SSH authentication audit exceeded its fixed scope.")
                    audit = list(server.audit.rows)
                result = envelope(
                    console, raw_json, code, scenario, candidates, accepted_secret, audit
                )
                _publish(directory, result)
        print(
            json.dumps(
                {
                    "status": "PASSED",
                    **evidence,
                    **verified,
                    "mode": "hydra-preflight" if scenario is None else "hydra-" + scenario,
                    "scope": {
                        "kind": "ssh",
                        "address": lab.HOST,
                        "ports": [port],
                        "username": USERNAME,
                    },
                    "lab_stopped": True,
                }
            ),
            flush=True,
        )
        return 0
    except (lab.LabError, OSError, ImportError) as exc:
        reason = (
            str(exc) if isinstance(exc, lab.LabError) else "The isolated SSH laboratory failed."
        )
        print(json.dumps({"status": "FAILED", "reason": reason}), flush=True)
        return 1
