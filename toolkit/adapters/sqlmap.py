"""Detection-only SQLMap integration for the two fixed isolated SQLite lab routes."""

import base64
import binascii
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from toolkit.adapters.nmap import LAB_HELPER, UNSHARE, _require_executable
from toolkit.contracts import PROFILES, CommandSpec, Conclusion, Finding, ParsedResult, TargetSpec
from toolkit.runner import redact_text, run_command

SQLMAP = Path("/usr/bin/sqlmap")
SYSTEM_PYTHON = Path("/usr/bin/python3")
SQLMAP_SCRIPT = Path("/usr/share/sqlmap/sqlmap.py")
SUPPORTED_VERSION = "1.8.7#stable"
LAB_TARGETS = {
    name: TargetSpec("web", f"http://127.0.0.1:18080/sql/{name}", (18080,), f"/sql/{name}")
    for name in ("vulnerable", "fixed")
}
_MAX_OUTPUT = PROFILES["sqlmap-get"].max_output_bytes
_NEGATIVE = "all tested parameters do not appear to be injectable"


def _validate_runtime():
    if sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ValueError("The SQLMap laboratory adapter requires an ordinary Linux user.")
    for executable in (SQLMAP, SYSTEM_PYTHON, UNSHARE):
        _require_executable(executable, system=True)
    for path in (SQLMAP, SYSTEM_PYTHON, SQLMAP_SCRIPT, UNSHARE):
        resolved = path.resolve(strict=True)
        for installed in (resolved, *resolved.parents):
            metadata = installed.stat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o022 or os.access(installed, os.W_OK):
                raise ValueError(
                    "The SQLMap installation must be root-owned and not user-writable."
                )
    if not SQLMAP_SCRIPT.is_file() or not os.access(SQLMAP_SCRIPT, os.R_OK):
        raise ValueError("The fixed SQLMap script is unavailable.")
    _require_executable(Path(sys.executable).absolute())
    if not LAB_HELPER.is_file():
        raise ValueError("The fixed laboratory helper is unavailable.")


def _inconclusive(reason):
    return ParsedResult(
        Conclusion.INCONCLUSIVE,
        "SQLMap evidence did not establish a completed, bounded GET-parameter test.",
        partial=True,
        parse_error=reason,
    )


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate structured evidence field.")
        result[key] = value
    return result


def _load_json(value):
    return json.loads(value, object_pairs_hook=_unique_pairs)


def _request_value(url, target):
    if not isinstance(url, str) or len(url) > 4096:
        raise ValueError("Invalid bounded request URL.")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "http"
        or parsed.netloc != "127.0.0.1:18080"
        or parsed.path != target.path
        or parsed.fragment
    ):
        raise ValueError("HTTP evidence is outside the fixed laboratory target.")
    pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
    if len(pairs) != 1 or pairs[0][0] != "id" or not 1 <= len(pairs[0][1]) <= 2048:
        raise ValueError("Only the fixed GET id parameter is permitted.")
    if "\x00" in pairs[0][1]:
        raise ValueError("Invalid HTTP parameter evidence.")
    return pairs[0][1]


def _console_conclusion(console):
    normal_end = re.findall(r"(?m)^\[\*\] ending @ [^\r\n]+$", console)
    if len(normal_end) != 1 or not console.rstrip().endswith(normal_end[0]):
        raise ValueError("SQLMap did not end normally.")
    if re.search(
        r"time limit|timed out|user aborted|HTTP error codes|resuming", console, re.IGNORECASE
    ):
        raise ValueError("SQLMap reported interrupted or resumed execution.")
    negative_lines = [
        line
        for line in console.splitlines()
        if re.match(r"^\[[0-9]{2}:[0-9]{2}:[0-9]{2}\] \[(?:ERROR|CRITICAL)\] " + _NEGATIVE, line)
    ]
    errors = [
        line
        for line in console.splitlines()
        if re.search(r"\[(?:ERROR|CRITICAL)\]", line) and line not in negative_lines
    ]
    if errors or "boolean-based blind" not in console:
        raise ValueError("SQLMap did not establish an error-free Boolean test.")
    parameter_blocks = re.findall(r"(?m)^Parameter: ([^\r\n]+)$", console)
    if parameter_blocks:
        if parameter_blocks != ["id (GET)"] or _NEGATIVE in console:
            raise ValueError("Conflicting or out-of-scope injection points.")
        if "sqlmap identified the following injection point(s)" not in console:
            raise ValueError("The final SQLMap injection summary is missing.")
        if not re.search(
            r"do you want to exploit this SQL injection\? \[Y/n\]\s+N(?:\s|$)", console
        ):
            raise ValueError("Post-detection exploitation was not explicitly declined.")
        if re.search(
            r"do you want to exploit this SQL injection\? \[Y/n\]\s+Y(?:\s|$)"
            r"|actively fingerprinting|\[INFO\] (?:testing|confirming) SQLite|^back-end DBMS:",
            console,
            re.MULTILINE | re.IGNORECASE,
        ):
            raise ValueError("The tool proceeded beyond the detection-only profile.")
        blocks = re.findall(
            r"(?m)^Parameter: id \(GET\)\s*\n"
            r"[ \t]+Type: boolean-based blind[ \t]*\n"
            r"[ \t]+Title: ([^\r\n]+)\n"
            r"[ \t]+Payload: ([^\r\n]+)",
            console,
        )
        if len(blocks) != 1 or len(re.findall(r"(?m)^\s+Type:", console)) != 1:
            raise ValueError("The final Boolean payload block is incomplete or ambiguous.")
        title, payload = blocks[0]
        if len(title) > 512 or len(payload) > 2048:
            raise ValueError("SQLMap payload evidence exceeds its limit.")
        return "detected", title, payload
    if len(negative_lines) != 1:
        raise ValueError("SQLMap reported no recognized final conclusion.")
    return "not_detected", "Boolean-only GET id test", None


def _validate_http(har, audit, completion, target):
    if not isinstance(audit, list) or not 1 <= len(audit) <= 150:
        raise ValueError("Missing or excessive server request audit.")
    if type(completion.get("requests")) is not int or completion["requests"] != len(audit):
        raise ValueError("The request audit count does not match completion.")
    server_requests = Counter()
    server_bodies = {}
    for entry in audit:
        if (
            not isinstance(entry, dict)
            or entry.get("method") != "GET"
            or entry.get("status") != 200
        ):
            raise ValueError("The server audit contains an unsuccessful or non-GET request.")
        value = _request_value(entry.get("url"), target)
        digest = entry.get("response_sha256", "")
        size = entry.get("response_bytes")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("The server response hash is absent or invalid.")
        if type(size) is not int or not 1 <= size <= 65536:
            raise ValueError("The server response size is absent or invalid.")
        server_requests[value] += 1
        server_bodies.setdefault(value, set()).add((digest, size))
    if not isinstance(har, dict) or not isinstance(har.get("log"), dict):
        raise ValueError("Missing HAR request evidence.")
    entries = har["log"].get("entries")
    if not isinstance(entries, list) or len(entries) != len(audit):
        raise ValueError("HAR and server request counts differ.")
    har_requests = Counter()
    for entry in entries:
        request, response = entry.get("request", {}), entry.get("response", {})
        if request.get("method") != "GET" or response.get("status") != 200:
            raise ValueError("HAR contains unsuccessful, redirected or non-GET traffic.")
        value = _request_value(request.get("url"), target)
        if request.get("postData") or request.get("cookies") or response.get("redirectURL"):
            raise ValueError("HAR contains a body, cookie or redirect outside the profile.")
        for header in request.get("headers", []):
            if header.get("name", "").lower() in {"cookie", "authorization", "proxy-authorization"}:
                raise ValueError(
                    "Session or authorization headers are outside this public lab profile."
                )
        content = response.get("content", {})
        if not isinstance(content.get("text"), str):
            raise ValueError("HAR lacks the response body required for audit comparison.")
        body = content["text"].encode("utf-8")
        if content.get("encoding") == "base64":
            body = base64.b64decode(body, validate=True)
        elif content.get("encoding"):
            raise ValueError("Unsupported HAR response-body encoding.")
        if (hashlib.sha256(body).hexdigest(), len(body)) not in server_bodies.get(value, set()):
            raise ValueError("HAR response content differs from the server audit.")
        har_requests[value] += 1
    if server_requests != har_requests or "1" not in server_requests:
        raise ValueError("HAR and server request scope differ, or the baseline is missing.")
    return server_requests, server_bodies


def parse_sqlmap_envelope(output, *, source_id, tool_version):
    if not output or len(output) > _MAX_OUTPUT:
        return _inconclusive("SQLMap envelope is empty or exceeds its limit.")
    if not source_id.strip() or len(source_id) > 200 or tool_version != SUPPORTED_VERSION:
        return _inconclusive("SQLMap provenance/version is unsupported.")
    try:
        envelope = _load_json(output.decode("utf-8"))
        if not isinstance(envelope, dict) or envelope.get("format") != "sqlmap-lab-envelope-v1":
            raise ValueError("Unsupported SQLMap evidence envelope.")
        for key in ("console", "har"):
            value = envelope.get(key)
            if not isinstance(value, str) or not value:
                raise ValueError("Missing SQLMap console or HAR source.")
            if hashlib.sha256(value.encode("utf-8")).hexdigest() != envelope.get(key + "_sha256"):
                raise ValueError("SQLMap source hashes differ from the envelope.")
        completion = envelope.get("completion")
        if not isinstance(completion, dict):
            raise ValueError("Missing independently verified completion.")
        scenario = completion.get("scenario")
        if scenario not in LAB_TARGETS:
            raise ValueError("Unknown fixed SQL laboratory scenario.")
        target = LAB_TARGETS[scenario]
        if (
            completion.get("tool") != "sqlmap"
            or completion.get("tool_version") != tool_version
            or type(completion.get("tool_exit_code")) is not int
            or completion["tool_exit_code"] != 0
            or completion.get("normal_end") is not True
            or completion.get("detection_only") is not True
            or completion.get("target") != target.address + "?id=1"
        ):
            raise ValueError("SQLMap completion is invalid or outside the fixed target.")
        conclusion, title, payload = _console_conclusion(envelope["console"])
        if completion.get("detection") != conclusion:
            raise ValueError("SQLMap console and helper conclusion differ.")
        requests, bodies = _validate_http(
            _load_json(envelope["har"]), envelope.get("audit"), completion, target
        )
        if payload:
            value = _request_value(target.address + "?" + payload, target)
            if (
                value not in requests
                or len({digest for values in bodies.values() for digest, _ in values}) < 2
            ):
                raise ValueError(
                    "The reported payload lacks matching, differing HTTP response evidence."
                )
        observed_at = datetime.now(UTC).isoformat()
        explanation = (
            "SQLMap reported Boolean-based injection for GET parameter id in the isolated lab; "
            "the bounded HTTP audit corroborates the reported payload and responses. "
            "No data extraction, writes, authentication bypass or operating-system action "
            "was tested."
            if conclusion == "detected"
            else "The completed Boolean-only GET id test reported no injection for this exact lab "
            "endpoint. This limited result does not establish that an application is secure."
        )
        explanation += (
            f" Verified {completion['requests']} HTTP requests with status 200 and normal exit 0. "
            f"Console SHA-256: {envelope['console_sha256']}; "
            f"HAR SHA-256: {envelope['har_sha256']}. "
            "Observation timestamp is the UTC interpretation time. SQLite was explicitly selected "
            "in the fixed profile, not independently discovered as a backend."
        )
        evidence = (
            f"Scenario: {scenario}; target: {target.address}; GET parameter: id\n"
            f"Title: {title}\nPayload: {payload or '(no injection payload reported)'}\n"
            f"Helper requests: {completion['requests']}; "
            f"successful HTTP responses: {len(envelope['audit'])}\n"
            f"Console SHA-256: {envelope['console_sha256']}\nHAR SHA-256: {envelope['har_sha256']}"
        )
        record = Finding(
            title="Boolean-based SQL injection reported for GET id"
            if payload
            else "No injection reported by the Boolean-only GET id test",
            tool_name="sqlmap",
            tool_version=tool_version,
            target=target.address,
            location=f"GET {target.address}?id=1",
            category="SQL injection" if payload else "SQL injection test observation",
            evidence=redact_text(evidence),
            source_id=f"{source_id}#sqlmap={scenario};parameter=id;method=GET",
            observed_at=observed_at,
            severity="Medium" if payload else "Informational",
            severity_basis=(
                "Reported Boolean control of a query condition; the demonstrated impact is limited "
                "to this read-only fixture with public synthetic rows. "
                "No extraction or write impact assessed."
                if payload
                else "No positive finding in the limited tested technique and parameter."
            ),
            confidence="Tool-reported with matching bounded HTTP evidence",
            recommendation=(
                "Use parameterized SQL and verify the corrected endpoint with the same "
                "bounded test."
            ),
            verification_status="unverified" if payload else "tool_observed",
        )
        return ParsedResult(
            Conclusion.DETECTED if payload else Conclusion.NOT_DETECTED,
            explanation,
            findings=(record,) if payload else (),
            observations=() if payload else (record,),
        )
    except (UnicodeError, ValueError, TypeError, KeyError, AttributeError, binascii.Error):
        return _inconclusive(
            "SQLMap completion, console, HAR or server audit is invalid or incomplete."
        )


class SQLMapAdapter:
    name = "sqlmap"
    profile = PROFILES["sqlmap-get"]
    targets = tuple(LAB_TARGETS.values())
    parser_version = "sqlmap-lab-envelope-1"

    def __init__(self):
        _validate_runtime()
        with tempfile.TemporaryDirectory(prefix="toolkit-sqlmap-version-") as directory:
            result = run_command(
                CommandSpec(SYSTEM_PYTHON, (str(SQLMAP_SCRIPT), "--version"), 5, 8192),
                Path(directory),
            )
        match = re.search(r"(?m)^([0-9]+\.[0-9]+\.[0-9]+#[A-Za-z0-9_-]+)\s*$", result.output)
        if (
            result.state != "completed"
            or result.partial
            or not result.cleanup_confirmed
            or not match
            or match.group(1) != SUPPORTED_VERSION
        ):
            raise ValueError("The supported installed SQLMap version could not be verified.")
        self.version = match.group(1)

    def build_command(self, target, profile, work_dir):
        _validate_runtime()
        modes = [name for name, allowed in LAB_TARGETS.items() if target == allowed]
        if len(modes) != 1 or profile != self.profile:
            raise ValueError("Only a fixed isolated SQLMap laboratory target/profile is supported.")
        if not work_dir.is_absolute():
            raise ValueError("An absolute private working directory is required.")
        try:
            outer_netns = os.readlink("/proc/self/ns/net")
        except OSError as exc:
            raise ValueError("The worker network namespace could not be verified.") from exc
        if not re.fullmatch(r"net:\[[0-9]+\]", outer_netns):
            raise ValueError("The worker network namespace identity is invalid.")
        return CommandSpec(
            UNSHARE,
            (
                "--user",
                "--map-current-user",
                "--net",
                "--keep-caps",
                str(Path(sys.executable).absolute()),
                str(LAB_HELPER),
                "--outer-netns",
                outer_netns,
                f"--sqlmap-{modes[0]}",
            ),
            self.profile.timeout_seconds,
            self.profile.max_output_bytes,
            structured_output_name="sqlmap.json",
        )

    def parse(self, output, *, source_id, tool_version):
        if tool_version != self.version:
            return _inconclusive("Recorded and installed SQLMap versions do not agree.")
        return parse_sqlmap_envelope(output, source_id=source_id, tool_version=tool_version)
