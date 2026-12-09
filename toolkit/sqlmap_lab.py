"""Fixed SQLMap Boolean GET laboratory; no host-network listener is permitted.

Only two public synthetic rows exist in an in-memory, query-only SQLite database.
The vulnerable endpoint is intentionally unsafe for comparison with parameter
binding. This module is invoked by lab_runner only after namespace verification.
"""

import codecs
import hashlib
import http.client
import json
import os
import queue
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

if __package__:
    from . import lab_runner as lab
else:
    import lab_runner as lab

PYTHON = "/usr/bin/python3"
SQLMAP = "/usr/share/sqlmap/sqlmap.py"
SQLMAP_WRAPPER = "/usr/bin/sqlmap"
VERSION = "1.8.7#stable"
PATHS = {"vulnerable": "/sql/vulnerable", "fixed": "/sql/fixed"}
ORIGIN = "http://127.0.0.1:18080"
OUTPUT_NAME = "sqlmap.json"
HAR_NAME = "sqlmap.har"
OUTPUT_LIMIT = 1_048_576
REQUEST_LIMIT = 150
PROCESS_TIMEOUT = 120
ITEM = b"PUBLIC_ITEM_ONE"
NO_ITEMS = b"No matching public items."
SQLMAP_ARGUMENTS = (
    "--batch",
    "--answers=exploit=N",
    "--disable-coloring",
    "--method=GET",
    "-p",
    "id",
    "--dbms=SQLite",
    "--technique=B",
    "--level=1",
    "--risk=1",
    "--threads=1",
    "--retries=0",
    "--timeout=3",
    "--time-limit=90",
    "--ignore-redirects",
    "--drop-set-cookie",
    "--ignore-proxy",
    "--skip-waf",
    "--skip-heuristics",
    "--flush-session",
    "--fresh-queries",
    "--output-dir=sqlmap-output",
    "--har=sqlmap.har",
)


def target_url(scenario):
    if scenario not in PATHS:
        raise lab.LabError("Only the two fixed SQL laboratory scenarios are permitted.")
    return ORIGIN + PATHS[scenario] + "?id=1"


class PublicDatabase:
    def __init__(self):
        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.executescript(
            "CREATE TABLE public_items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);"
            "INSERT INTO public_items VALUES (1, 'PUBLIC_ITEM_ONE'), (2, 'PUBLIC_ITEM_TWO');"
            "PRAGMA query_only=ON;"
        )
        self.connection.set_authorizer(self.authorize)
        self.lock = threading.Lock()

    @staticmethod
    def authorize(action, first, second, *_):
        allowed = action == sqlite3.SQLITE_SELECT
        allowed |= action == sqlite3.SQLITE_READ and first == "public_items"
        allowed |= action == sqlite3.SQLITE_FUNCTION and second != "load_extension"
        return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY

    def response(self, scenario, value):
        with self.lock:
            budget = 100

            def progress():
                nonlocal budget
                budget -= 1
                return int(budget < 0)

            self.connection.set_progress_handler(progress, 1000)
            try:
                if scenario == "vulnerable":
                    # Intentional defect in this isolated, read-only synthetic lab.
                    rows = self.connection.execute(
                        "SELECT id, name FROM public_items WHERE id = " + value
                    ).fetchmany(3)
                elif scenario == "fixed":
                    rows = self.connection.execute(
                        "SELECT id, name FROM public_items WHERE id = ?", (value,)
                    ).fetchmany(3)
                else:
                    raise lab.LabError("Unknown fixed SQL laboratory endpoint.")
            except sqlite3.Error:
                return b"The synthetic public-item query could not be interpreted."
            finally:
                self.connection.set_progress_handler(None, 0)
            return (
                "\n".join(f"{identifier}: {name}" for identifier, name in rows).encode("utf-8")
                if rows
                else NO_ITEMS
            )

    def close(self):
        self.connection.close()


class SQLHandler(lab.LabHandler):
    def send_error(self, code, message=None, explain=None):
        self.server.violation = True
        super().send_error(code, "Unsupported laboratory request.")

    def do_GET(self):
        self._sql_request("GET")

    def do_HEAD(self):
        self._sql_request("HEAD")

    def do_OPTIONS(self):
        self._sql_request("OPTIONS")

    def do_POST(self):
        self._sql_request("POST")

    def do_PUT(self):
        self._sql_request("PUT")

    def do_DELETE(self):
        self._sql_request("DELETE")

    def _sql_request(self, method):
        server = self.server
        with server.audit_lock:
            if len(server.audit) >= REQUEST_LIMIT:
                server.violation = True
                status, body = 429, b"The fixed laboratory request limit was reached."
            else:
                status, body = self._evaluate(method)
                server.audit.append(
                    {
                        "method": method,
                        "url": ORIGIN + self.path,
                        "status": status,
                        "response_sha256": hashlib.sha256(body).hexdigest(),
                        "response_bytes": len(body),
                    }
                )
                if status != 200:
                    server.violation = True
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(body)

    def _evaluate(self, method):
        invalid = (400, b"Request outside the fixed SQL laboratory scenario.")
        if (
            method != "GET"
            or self.headers.get("Host") != "127.0.0.1:18080"
            or self.headers.get("Cookie")
            or self.headers.get("Authorization")
            or self.headers.get("Content-Length", "0") != "0"
            or len(self.path) > 4096
        ):
            return invalid
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.fragment:
            return invalid
        paths = PATHS.values() if self.server.allowed_path is None else [self.server.allowed_path]
        if parsed.path not in paths:
            return invalid
        try:
            pairs = parse_qsl(
                parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1
            )
        except ValueError:
            return invalid
        if len(pairs) != 1 or pairs[0][0] != "id" or not 1 <= len(pairs[0][1]) <= 2048:
            return invalid
        if "\x00" in pairs[0][1]:
            return invalid
        scenario = next(name for name, path in PATHS.items() if path == parsed.path)
        return 200, self.server.database.response(scenario, pairs[0][1])


class SQLServer(lab.LabServer):
    def __init__(self, *args, **kwargs):
        self.database = PublicDatabase()
        self.audit = []
        self.violation = False
        self.audit_lock = threading.Lock()
        self.allowed_path = None
        try:
            super().__init__(*args, **kwargs)
        except Exception:
            self.database.close()
            raise

    def server_close(self):
        try:
            super().server_close()
        finally:
            self.database.close()


def _probe(path, value):
    connection = http.client.HTTPConnection(lab.HOST, lab.OPEN_PORT, timeout=2)
    try:
        connection.request("GET", path + "?id=" + quote(value, safe=""))
        response = connection.getresponse()
        body = response.read(1024)
        if response.status != 200 or response.getheader("Server") != "Toolkit-Lab/1.0":
            raise lab.LabError("The isolated SQL service identity could not be verified.")
        return body
    finally:
        connection.close()


def verify_service():
    expected = {
        ("vulnerable", "1"): True,
        ("vulnerable", "1 AND 1=1"): True,
        ("vulnerable", "1 AND 1=2"): False,
        ("fixed", "1"): True,
        ("fixed", "1 AND 1=1"): False,
        ("fixed", "1 AND 1=2"): False,
    }
    for (scenario, value), present in expected.items():
        body = _probe(PATHS[scenario], value)
        if (ITEM in body) is not present or (not present and body != NO_ITEMS):
            raise lab.LabError("The vulnerable/fixed SQL laboratory comparison failed.")
    return {"vulnerable_true_false_verified": True, "fixed_parameter_binding_verified": True}


@contextmanager
def sql_service():
    server = SQLServer((lab.HOST, lab.OPEN_PORT), SQLHandler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    started = False
    try:
        thread.start()
        started = True
        yield server
    finally:
        if started:
            server.shutdown()
            thread.join(timeout=2)
        server.server_close()


def _trusted_runtime():
    for name in (PYTHON, SQLMAP, SQLMAP_WRAPPER):
        resolved = Path(name).resolve(strict=True)
        for path in (resolved, *resolved.parents):
            metadata = path.stat()
            if (
                metadata.st_uid == os.geteuid()
                or metadata.st_mode & 0o022
                or os.access(path, os.W_OK)
            ):
                raise lab.LabError("The fixed SQLMap installation must not be user-writable.")
        if not resolved.is_file() or not resolved.stat().st_mode & 0o111:
            raise lab.LabError("The fixed SQLMap installation is unavailable.")


def _run_sqlmap(directory, scenario, server=None):
    _trusted_runtime()
    try:
        process = subprocess.Popen(
            [PYTHON, SQLMAP, "--url=" + target_url(scenario), *SQLMAP_ARGUMENTS],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            cwd=directory,
            env={**lab.ENVIRONMENT, "HOME": str(directory)},
            bufsize=0,
        )
    except OSError as exc:
        raise lab.LabError("The fixed SQLMap laboratory command could not start.") from exc
    chunks = queue.Queue(maxsize=8)
    stop = threading.Event()

    def reader():
        try:
            while not stop.is_set():
                chunk = process.stdout.read(4096)
                while not stop.is_set():
                    try:
                        chunks.put(chunk, timeout=0.1)
                        break
                    except queue.Full:
                        pass
                if not chunk:
                    return
        except OSError:
            while not stop.is_set():
                try:
                    chunks.put(None, timeout=0.1)
                    return
                except queue.Full:
                    pass

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    output = bytearray()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    deadline = time.monotonic() + PROCESS_TIMEOUT
    ended = False
    try:
        while not ended or process.poll() is None:
            if time.monotonic() >= deadline:
                raise lab.LabError(
                    "The fixed SQLMap laboratory command exceeded its runtime limit."
                )
            if server is not None and server.violation:
                raise lab.LabError(
                    "SQLMap requests exceeded the approved laboratory scope or limit."
                )
            try:
                chunk = chunks.get(timeout=0.1)
            except queue.Empty:
                continue
            if chunk is None:
                raise lab.LabError("SQLMap output could not be read.")
            if not chunk:
                ended = True
                continue
            if len(output) + len(chunk) > OUTPUT_LIMIT:
                raise lab.LabError("SQLMap output exceeded its limit.")
            output.extend(chunk)
            sys.stdout.write(decoder.decode(chunk))
            sys.stdout.flush()
        sys.stdout.write(decoder.decode(b"", final=True))
        sys.stdout.flush()
        return output.decode("utf-8", errors="replace"), process.returncode
    finally:
        stop.set()
        try:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=3)
        except (OSError, subprocess.SubprocessError) as exc:
            raise lab.LabError("SQLMap child cleanup could not be confirmed.") from exc
        thread.join(timeout=1)
        process.stdout.close()


def _completion(console, returncode, scenario):
    negative = "all tested parameters do not appear to be injectable"
    detected = (
        "sqlmap identified the following injection point(s)" in console
        and re.search(r"(?m)^Parameter: id \(GET\)\s*$", console)
        and re.search(r"(?m)^\s+Type: boolean-based blind\s*$", console)
    )
    normal_end = len(re.findall(r"(?m)^\[\*\] ending @ .+\s*$", console)) == 1
    exploit_declined = re.search(
        r"do you want to exploit this SQL injection\?\s*\[Y/n\]\s*N(?:\s|$)",
        console,
        re.IGNORECASE,
    )
    errors = [
        line
        for line in console.splitlines()
        if re.search(r"\[(?:ERROR|CRITICAL)\]", line) and negative not in line
    ]
    if (
        returncode != 0
        or "{" + VERSION + "}" not in console
        or not normal_end
        or errors
        or "boolean-based blind" not in console
        or bool(detected) == (negative in console)
        or (detected and not exploit_declined)
        or re.search(
            r"do you want to exploit this SQL injection\?\s*\[Y/n\]\s*Y\b|actively fingerprinting",
            console,
            re.IGNORECASE,
        )
        or re.search(
            r"time limit|timed out|user aborted|HTTP error codes|resuming", console, re.IGNORECASE
        )
    ):
        raise lab.LabError("SQLMap did not establish normal completion of the fixed Boolean test.")
    return {
        "tool": "sqlmap",
        "tool_version": VERSION,
        "tool_exit_code": returncode,
        "target": target_url(scenario),
        "scenario": scenario,
        "normal_end": True,
        "detection_only": True,
        "detection": "detected" if detected else "not_detected",
    }


def _publish(directory, envelope):
    content = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
    if len(content) > OUTPUT_LIMIT:
        raise lab.LabError("The SQLMap evidence envelope exceeded its size limit.")
    descriptor, temporary = tempfile.mkstemp(
        prefix=".sqlmap-envelope-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, directory / OUTPUT_NAME)
    finally:
        os.unlink(temporary)


def scan(scenario, server):
    directory = Path.cwd()
    metadata = directory.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise lab.LabError("The SQLMap working directory must be private.")
    for name in (OUTPUT_NAME, HAR_NAME, "sqlmap-output"):
        path = directory / name
        if path.exists() or path.is_symlink():
            raise lab.LabError("Refusing to replace existing SQLMap laboratory output.")
    console, exit_code = _run_sqlmap(directory, scenario, server)
    completion = _completion(console, exit_code, scenario)
    with server.audit_lock:
        audit = list(server.audit)
        if server.violation or not 1 <= len(audit) <= REQUEST_LIMIT:
            raise lab.LabError("The SQLMap request audit did not confirm the fixed scope.")
    har_path = directory / HAR_NAME
    if har_path.is_symlink() or not har_path.is_file() or har_path.stat().st_nlink != 1:
        raise lab.LabError("The SQLMap HTTP audit file is unavailable.")
    with har_path.open("rb") as stream:
        raw_har = stream.read(OUTPUT_LIMIT + 1)
    if not 0 < len(raw_har) <= OUTPUT_LIMIT:
        raise lab.LabError("The SQLMap HTTP audit file exceeded its limit.")
    try:
        har = raw_har.decode("utf-8")
        json.loads(har)
    except (UnicodeError, ValueError) as exc:
        raise lab.LabError("The SQLMap HTTP audit file is invalid.") from exc
    completion["requests"] = len(audit)
    _publish(
        directory,
        {
            "format": "sqlmap-lab-envelope-v1",
            "console": console,
            "console_sha256": hashlib.sha256(console.encode("utf-8")).hexdigest(),
            "har": har,
            "har_sha256": hashlib.sha256(raw_har).hexdigest(),
            "audit": audit,
            "completion": completion,
        },
    )
    return completion


def run(evidence, scenario=None):
    try:
        with sql_service() as server:
            verified = verify_service()
            if server.violation or len(server.audit) != 6:
                raise lab.LabError("The SQL laboratory preflight request audit failed.")
            evidence = {
                **evidence,
                "scope": {
                    "kind": "web",
                    "origin": ORIGIN,
                    "paths": list(PATHS.values()) if scenario is None else [PATHS[scenario]],
                    "method": "GET",
                    "parameter": "id",
                    "ports": [lab.OPEN_PORT],
                },
            }
            if scenario is None:
                result = {"mode": "sqlmap-preflight", "probe_requests": len(server.audit)}
            else:
                target_url(scenario)
                with server.audit_lock:
                    server.audit.clear()
                    server.violation = False
                    server.allowed_path = PATHS[scenario]
                print(json.dumps({"status": "LAB_READY", **evidence, **verified}), flush=True)
                result = {"mode": "sqlmap-" + scenario, **scan(scenario, server)}
        print(
            json.dumps({"status": "PASSED", **evidence, **verified, **result, "lab_stopped": True}),
            flush=True,
        )
        return 0
    except (lab.LabError, OSError, http.client.HTTPException) as exc:
        reason = (
            str(exc) if isinstance(exc, lab.LabError) else "The isolated SQL laboratory failed."
        )
        print(json.dumps({"status": "FAILED", "reason": reason}), flush=True)
        return 1
