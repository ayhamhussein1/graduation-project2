"""Fixed ephemeral loopback lab; directly exec this file after Linux unshare.

This standalone script uses only the standard library. It cannot select targets,
ports, executable paths, command arguments or output paths from user input.
The parent must remain the owning unprivileged process in the outer network
namespace: unshare must exec this script directly, without --fork or a shell.
The trusted caller reads its kernel namespace identity before unshare and passes
it through --outer-netns; this value never comes from a browser or target input.
"""

import argparse
import codecs
import errno
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import queue
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

IP = "/usr/bin/ip"
NMAP = "/usr/bin/nmap"
NIKTO = "/usr/bin/nikto"
PERL = "/usr/bin/perl"
NIKTO_SCRIPT = "/var/lib/nikto/nikto.pl"
NIKTO_CONFIG = "/etc/nikto.conf"
HOST = "127.0.0.1"
OPEN_PORT = 18080
CLOSED_PORT = 18081
BODY = b"Toolkit-Lab: dedicated isolated ephemeral HTTP service.\n"
XML_NAME = "nmap.xml"
NIKTO_XML_NAME = "nikto.xml"
NIKTO_ENVELOPE_NAME = "nikto.json"
NIKTO_OUTPUT_LIMIT = 1_048_576
NIKTO_TIMEOUT = 120
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
NMAP_ARGUMENTS = (
    "-sT",
    "-Pn",
    "-n",
    "-sV",
    "--version-light",
    "--unprivileged",
    "--max-retries",
    "1",
    "--host-timeout",
    "30s",
    "--max-parallelism",
    "1",
    "--no-stylesheet",
    "-p",
    "18080,18081",
    "-oX",
    XML_NAME,
    HOST,
)
NIKTO_ARGUMENTS = (
    "-Plugins",
    "headers;httpoptions;report_xml",
    "-ask",
    "no",
    "-nointeractive",
    "-nolookup",
    "-nossl",
    "-host",
    "http://127.0.0.1:18080/",
    "-Format",
    "xml",
    "-output",
    NIKTO_XML_NAME,
    "-maxtime",
    "60s",
    "-timeout",
    "3",
    "-config",
    NIKTO_CONFIG,
)


class LabError(RuntimeError):
    """A failed prerequisite is never a security conclusion."""


def _namespace_identity(expected_outer):
    if not re.fullmatch(r"net:\[\d+\]", expected_outer):
        raise LabError("The caller must supply a valid recorded outer network namespace.")
    if platform.system() != "Linux" or os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise LabError("An unprivileged Linux user and a separate network namespace are required.")
    parent = os.getppid()
    if parent <= 1:
        raise LabError("The owning outer-namespace parent could not be verified.")
    try:
        status = Path(f"/proc/{parent}/status").read_text(encoding="ascii")
        match = re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", status, re.MULTILINE)
        if match is None or any(int(value) != os.getuid() for value in match.groups()):
            raise LabError("The owning parent must use the same unprivileged account.")
        current = os.readlink("/proc/self/ns/net")
    except OSError as exc:
        raise LabError("Network namespace ownership could not be verified.") from exc
    if (
        parent != os.getppid()
        or current == expected_outer
        or not re.fullmatch(r"net:\[\d+\]", current)
    ):
        raise LabError("Refusing to run a lab in the parent or an unverified network namespace.")
    return {
        "namespace": current,
        "parent_namespace": expected_outer,
        "parent_pid": parent,
        "uid": os.getuid(),
        "parent_uid": os.getuid(),
    }


def _trusted_executable(path):
    if path not in {IP, NMAP, NIKTO, PERL, NIKTO_SCRIPT}:
        raise LabError("Only fixed installed lab executables are permitted.")
    try:
        metadata = os.stat(path)
    except OSError as exc:
        raise LabError("A required fixed executable is unavailable.") from exc
    # Root-owned host files can appear as unmapped UID 65534 in a user namespace.
    # Reject user-owned/writable files rather than confusing that mapping with
    # host-root ownership. Outer preflight verifies the installed host binaries.
    if (
        not stat.S_ISREG(metadata.st_mode)
        or not metadata.st_mode & 0o111
        or metadata.st_mode & 0o022
        or metadata.st_uid == os.geteuid()
        or os.access(path, os.W_OK)
    ):
        raise LabError("The fixed executable must be installed and not user-writable.")
    return path


def _ip(arguments):
    try:
        result = subprocess.run(
            [IP, *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
            timeout=3,
            env=ENVIRONMENT,
            shell=False,
        )
        if len(result.stdout) > 65_536:
            raise LabError("Network verification output exceeded its limit.")
        return result.stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise LabError("Network namespace verification command failed.") from exc


def _ip_json(arguments):
    try:
        value = json.loads(_ip(arguments))
    except (ValueError, TypeError) as exc:
        raise LabError("Network verification returned invalid structured output.") from exc
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise LabError("Network verification returned an unexpected structure.")
    return value


def verify_namespace(expected_outer):
    # User-namespace ptrace restrictions may prohibit reading the parent's netns
    # from here. The fixed caller records it before unshare instead.
    identity = _namespace_identity(expected_outer)  # Before every listener and executable.
    _trusted_executable(IP)
    links = _ip_json(["-j", "link", "show"])
    if len(links) != 1 or links[0].get("ifname") != "lo":
        raise LabError("The lab namespace must contain only the loopback interface.")
    _ip(["link", "set", "dev", "lo", "up"])
    links = _ip_json(["-j", "link", "show"])
    if len(links) != 1 or links[0].get("ifname") != "lo" or "UP" not in links[0].get("flags", []):
        raise LabError("The isolated loopback interface could not be verified as up.")
    routes = []
    for family in ("-4", "-6"):
        routes.extend(_ip_json(["-j", family, "route", "show", "table", "all"]))
    for route in routes:
        try:
            network = ipaddress.ip_network(route.get("dst", ""), strict=False)
        except ValueError as exc:
            raise LabError("The lab namespace must have no default or ambiguous routes.") from exc
        if route.get("dev") != "lo" or not network.is_loopback or route.get("gateway"):
            raise LabError("The lab namespace must have no routes outside loopback.")
    if _namespace_identity(expected_outer) != identity:
        raise LabError("Namespace ownership changed during verification.")
    return {
        **identity,
        "interfaces": ["lo"],
        "routes": routes,
        "default_routes": [],
        "scope": {"kind": "network", "address": HOST, "ports": [OPEN_PORT, CLOSED_PORT]},
    }


class LabHandler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Toolkit-Lab/1.0"

    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._response(include_body=True)

    def do_HEAD(self):
        self._response(include_body=False)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def _response(self, *, include_body):
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        if include_body:
            self.wfile.write(BODY)


class LabServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 4

    def get_request(self):
        connection, address = super().get_request()
        # Keep an idle service-detection probe open beyond Nmap's tcpwrapped
        # threshold. The outer fixed command and runner still bound all runtime.
        connection.settimeout(10)
        return connection, address

    def handle_error(self, request, client_address):
        if isinstance(sys.exception(), (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        # Never serialize probe bytes, peer details, exceptions or local paths.
        print("Lab HTTP request could not be completed.", file=sys.stderr, flush=True)


def _verify_services():
    connection = http.client.HTTPConnection(HOST, OPEN_PORT, timeout=2)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        if (
            response.status != 200
            or response.getheader("Server") != "Toolkit-Lab/1.0"
            or response.read(len(BODY) + 1) != BODY
        ):
            raise LabError("The dedicated lab HTTP service returned unexpected data.")
    finally:
        connection.close()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        if probe.connect_ex((HOST, CLOSED_PORT)) != errno.ECONNREFUSED:
            raise LabError("The reserved comparison port is not confirmed closed.")


@contextmanager
def lab_service():
    # A bound non-listening socket reserves the comparison port but still rejects
    # TCP connects. No other service in this namespace can occupy the port.
    closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server, thread = None, None
    started = False
    try:
        closed.bind((HOST, CLOSED_PORT))
        server = LabServer((HOST, OPEN_PORT), LabHandler)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        started = True
        _verify_services()
        yield
    finally:
        try:
            if server is not None:
                if started:
                    server.shutdown()
                    thread.join(timeout=2)
                server.server_close()
        finally:
            closed.close()


def _scan():
    _trusted_executable(NMAP)
    directory = Path.cwd()
    metadata = directory.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise LabError("The scan working directory must be private to the application account.")
    xml = directory / XML_NAME
    if xml.exists() or xml.is_symlink():
        raise LabError("Refusing to replace an existing scan output file.")
    try:
        result = subprocess.run(
            [NMAP, *NMAP_ARGUMENTS],
            stdin=subprocess.DEVNULL,
            shell=False,
            cwd=directory,
            env=ENVIRONMENT,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise LabError("The fixed Nmap lab command failed to finish.") from exc
    if result.returncode != 0:
        raise LabError("The fixed Nmap lab command returned an execution error.")
    if xml.is_symlink() or not xml.is_file() or not 0 < xml.stat().st_size <= 1_048_576:
        raise LabError("The fixed Nmap lab command did not produce bounded XML output.")


def _nikto_completion(output, returncode):
    # Nikto 2.5 returns 1 for findings as well as execution errors. End Time and
    # hosts tested are also printed after maxtime: require its normal summary.
    summaries = re.findall(
        r"^\+\s+(\d+) requests: (\d+) error\(s\) and (\d+) item\(s\) "
        r"reported on remote host\s*$",
        output,
        re.MULTILINE,
    )
    hosts = re.findall(r"^\+\s+(\d+) host\(s\) tested\s*$", output, re.MULTILINE)
    if (
        returncode not in {0, 1}
        or re.search(r"ERROR\s*:|Scan terminated|maximum execution time", output, re.IGNORECASE)
        or len(summaries) != 1
        or hosts != ["1"]
        or int(summaries[0][0]) < 1
        or int(summaries[0][1]) != 0
    ):
        raise LabError("The fixed Nikto lab command did not confirm error-free completion.")
    return {
        "tool": "nikto",
        "tool_exit_code": returncode,
        "requests": int(summaries[0][0]),
        "errors": 0,
        "items": int(summaries[0][2]),
        "hosts_tested": 1,
    }


def _nikto_process(directory):
    # Stream progress while retaining at most the fixed cap in memory. Never
    # persist a raw progress file; the owning runner redacts its received text.
    try:
        process = subprocess.Popen(
            [PERL, NIKTO_SCRIPT, *NIKTO_ARGUMENTS],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            cwd=directory,
            env={**ENVIRONMENT, "HOME": str(directory)},
            bufsize=0,
        )
    except OSError as exc:
        raise LabError("The fixed Nikto lab command could not start.") from exc
    chunks = queue.Queue(maxsize=8)
    stop = threading.Event()

    def read_output():
        try:
            while not stop.is_set():
                chunk = process.stdout.read(4096)
                while not stop.is_set():
                    try:
                        chunks.put(chunk, timeout=0.1)
                        break
                    except queue.Full:
                        continue
                if not chunk:
                    return
        except OSError:
            while not stop.is_set():
                try:
                    chunks.put(None, timeout=0.1)
                    return
                except queue.Full:
                    continue

    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    output = bytearray()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    deadline = time.monotonic() + NIKTO_TIMEOUT
    finished_output = False
    try:
        while not finished_output or process.poll() is None:
            if time.monotonic() >= deadline:
                raise LabError("The fixed Nikto lab command exceeded its runtime limit.")
            try:
                chunk = chunks.get(timeout=0.1)
            except queue.Empty:
                continue
            if chunk is None:
                raise LabError("The fixed Nikto lab command output could not be read.")
            if not chunk:
                finished_output = True
                continue
            if len(output) + len(chunk) > NIKTO_OUTPUT_LIMIT:
                raise LabError("The fixed Nikto lab command exceeded its output limit.")
            output.extend(chunk)
            sys.stdout.write(decoder.decode(chunk))
            sys.stdout.flush()
        sys.stdout.write(decoder.decode(b"", final=True))
        sys.stdout.flush()
        return _nikto_completion(output.decode("utf-8", errors="replace"), process.returncode)
    finally:
        stop.set()
        try:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=3)
        except (OSError, subprocess.SubprocessError) as exc:
            raise LabError("The fixed Nikto lab command cleanup could not be confirmed.") from exc
        reader.join(timeout=1)
        process.stdout.close()


def _nikto_scan():
    # The installed Nikto shell wrapper is verified, but trusted Perl executes
    # the fixed script directly so /usr/bin/env and a shell cannot choose Perl.
    for executable in (NIKTO, PERL, NIKTO_SCRIPT):
        _trusted_executable(executable)
    for name in ("/", "/usr", "/usr/bin", "/var", "/var/lib", "/var/lib/nikto", "/etc"):
        metadata = os.stat(name)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_mode & 0o022
            or metadata.st_uid == os.geteuid()
            or os.access(name, os.W_OK)
        ):
            raise LabError("The fixed Nikto installation directories must not be user-writable.")
    metadata = os.stat(NIKTO_CONFIG)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_mode & 0o022
        or metadata.st_uid == os.geteuid()
        or os.access(NIKTO_CONFIG, os.W_OK)
    ):
        raise LabError("The fixed Nikto configuration must not be user-writable.")
    directory = Path.cwd()
    metadata = directory.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise LabError("The scan working directory must be private to the application account.")
    xml = directory / NIKTO_XML_NAME
    envelope = directory / NIKTO_ENVELOPE_NAME
    if xml.exists() or xml.is_symlink() or envelope.exists() or envelope.is_symlink():
        raise LabError("Refusing to replace an existing scan output file.")
    completion = _nikto_process(directory)
    if xml.is_symlink() or not xml.is_file() or not 0 < xml.stat().st_size <= NIKTO_OUTPUT_LIMIT:
        raise LabError("The fixed Nikto lab command did not produce bounded XML output.")
    _write_nikto_envelope(directory, xml, completion)
    return completion


def _write_nikto_envelope(directory, xml, completion):
    # Nikto 2.5's XML header contains stale host/end fields. Preserve its actual
    # bytes and bind them to the independently verified console completion.
    with xml.open("rb") as stream:
        raw = stream.read(NIKTO_OUTPUT_LIMIT + 1)
    if not 0 < len(raw) <= NIKTO_OUTPUT_LIMIT:
        raise LabError("The fixed Nikto lab command did not produce bounded XML output.")
    try:
        xml_text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise LabError("The fixed Nikto XML output is not valid UTF-8.") from exc
    content = json.dumps(
        {
            "format": "nikto-xml-envelope-v1",
            "xml": xml_text,
            "xml_sha256": hashlib.sha256(raw).hexdigest(),
            "completion": completion,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    if len(content) > NIKTO_OUTPUT_LIMIT:
        raise LabError("The fixed Nikto completion envelope exceeded its output limit.")
    descriptor, temporary = tempfile.mkstemp(
        prefix=".nikto-envelope-", suffix=".tmp", dir=directory
    )
    try:
        # mkstemp creates mode 0600. A hard link publishes the fully flushed file
        # atomically and refuses an existing destination, unlike os.replace.
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, directory / NIKTO_ENVELOPE_NAME)
    finally:
        os.unlink(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outer-netns", required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--preflight", action="store_true")
    modes.add_argument("--scan", action="store_true")
    modes.add_argument("--nikto-scan", action="store_true")
    modes.add_argument("--sqlmap-preflight", action="store_true")
    modes.add_argument("--sqlmap-vulnerable", action="store_true")
    modes.add_argument("--sqlmap-fixed", action="store_true")
    modes.add_argument("--hydra-preflight", action="store_true")
    modes.add_argument("--hydra-success", action="store_true")
    modes.add_argument("--hydra-exhausted", action="store_true")
    args = parser.parse_args(argv)
    try:
        evidence = verify_namespace(args.outer_netns)
        if args.hydra_preflight or args.hydra_success or args.hydra_exhausted:
            if __package__:
                from . import hydra_lab
            else:
                import hydra_lab

            scenario = (
                "success" if args.hydra_success else "exhausted" if args.hydra_exhausted else None
            )
            return hydra_lab.run(evidence, scenario)
        if args.sqlmap_preflight or args.sqlmap_vulnerable or args.sqlmap_fixed:
            if __package__:
                from . import sqlmap_lab
            else:
                import sqlmap_lab

            scenario = (
                "vulnerable" if args.sqlmap_vulnerable else "fixed" if args.sqlmap_fixed else None
            )
            return sqlmap_lab.run(evidence, scenario)
        completion = {}
        with lab_service():
            if args.scan or args.nikto_scan:
                print(json.dumps({"status": "LAB_READY", **evidence}), flush=True)
                if args.nikto_scan:
                    completion = _nikto_scan()
                else:
                    _scan()
        print(
            json.dumps(
                {
                    "status": "PASSED",
                    "mode": "nikto-scan"
                    if args.nikto_scan
                    else "scan"
                    if args.scan
                    else "preflight",
                    **evidence,
                    **completion,
                    "http_response_verified": True,
                    "closed_port_verified": True,
                    "lab_stopped": True,
                }
            ),
            flush=True,
        )
        return 0
    except (LabError, OSError, http.client.HTTPException) as exc:
        # Keep OS exception details and local paths out of persisted task logs.
        message = str(exc) if isinstance(exc, LabError) else "The isolated lab operation failed."
        print(json.dumps({"status": "FAILED", "reason": message}), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
