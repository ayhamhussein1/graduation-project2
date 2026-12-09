"""Bounded SSH authentication verification against the two ephemeral lab services."""

import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from toolkit.adapters.nmap import LAB_HELPER, UNSHARE, _require_executable
from toolkit.contracts import PROFILES, CommandSpec, Conclusion, Finding, ParsedResult, TargetSpec
from toolkit.runner import run_command

HYDRA = Path("/usr/bin/hydra")
SYSTEM_PYTHON = Path("/usr/bin/python3")
PARAMIKO_MODULE = Path("/usr/lib/python3/dist-packages/paramiko/__init__.py")
SUPPORTED_VERSION = "9.5"
LAB_USERNAME = "toolkit-lab"
LAB_TARGETS = {
    "success": TargetSpec("ssh", "127.0.0.1", (18022,)),
    "exhausted": TargetSpec("ssh", "127.0.0.1", (18023,)),
}
_MAX_OUTPUT = PROFILES["hydra-ssh"].max_output_bytes


def _validate_runtime():
    if sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ValueError("The Hydra laboratory adapter requires an ordinary Linux user.")
    for executable in (HYDRA, SYSTEM_PYTHON, UNSHARE):
        _require_executable(executable, system=True)
    for path in (HYDRA, SYSTEM_PYTHON, UNSHARE, PARAMIKO_MODULE):
        resolved = path.resolve(strict=True)
        for installed in (resolved, *resolved.parents):
            metadata = installed.stat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o022 or os.access(installed, os.W_OK):
                raise ValueError(
                    "The Hydra/SSH installation must be root-owned and not user-writable."
                )
    if not PARAMIKO_MODULE.is_file() or not os.access(PARAMIKO_MODULE, os.R_OK):
        raise ValueError("The fixed system Paramiko installation is unavailable.")
    if not LAB_HELPER.is_file():
        raise ValueError("The fixed laboratory helper is unavailable.")


def _inconclusive(reason):
    return ParsedResult(
        Conclusion.INCONCLUSIVE,
        "Hydra evidence did not establish a completed, bounded laboratory authentication test.",
        partial=True,
        parse_error=reason,
    )


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate evidence field.")
        result[key] = value
    return result


def _load_json(value):
    return json.loads(value, object_pairs_hook=_unique_pairs)


def _validate_audit(audit, completion):
    if not isinstance(audit, list) or not 1 <= len(audit) <= 3:
        raise ValueError("Missing or excessive authentication audit.")
    accepted = 0
    for index, row in enumerate(audit, 1):
        if (
            not isinstance(row, dict)
            or set(row) != {"username", "candidate_index", "accepted"}
            or row["username"] != LAB_USERNAME
            or type(row["candidate_index"]) is not int
            or row["candidate_index"] != index
            or type(row["accepted"]) is not bool
        ):
            raise ValueError("Authentication audit is outside the fixed candidate list.")
        accepted += row["accepted"]
    if (
        type(completion.get("attempts")) is not int
        or completion["attempts"] != len(audit)
        or type(completion.get("successes")) is not int
        or completion["successes"] != accepted
        or accepted not in {0, 1}
        or (accepted and not audit[-1]["accepted"])
        or (not accepted and len(audit) != 3)
    ):
        raise ValueError("Authentication audit is incomplete or contradicts completion.")
    return accepted


def _validate_sources(console, structured, port, accepted):
    if not isinstance(structured, dict) or set(structured) != {
        "generator",
        "results",
        "success",
        "errormessages",
        "quantityfound",
    }:
        raise ValueError("Unsupported Hydra JSON structure.")
    generator = structured["generator"]
    if (
        not isinstance(generator, dict)
        or generator.get("software") != "Hydra"
        or generator.get("version") != "v" + SUPPORTED_VERSION
        or generator.get("server") != "127.0.0.1"
        or generator.get("service") != "ssh"
        or generator.get("jsonoutputversion") != "1.00"
        or structured["success"] is not True
        or structured["errormessages"] != []
        or type(structured["quantityfound"]) is not int
        or structured["quantityfound"] != accepted
    ):
        raise ValueError("Hydra did not report an error-free scoped execution.")
    commandline = generator.get("commandline")
    if not isinstance(commandline, str) or not re.fullmatch(
        r"/usr/bin/hydra -l toolkit-lab -P /proc/self/fd/[0-9]+ "
        r"-t 1 -f -I -K -4 -w 3 -W 1 -s "
        + str(port)
        + r" -o /proc/self/fd/[0-9]+ -b jsonv1 127\.0\.0\.1 ssh",
        commandline,
    ):
        raise ValueError("Hydra JSON does not identify the fixed command.")
    results = structured["results"]
    if not isinstance(results, list) or len(results) != accepted:
        raise ValueError("Hydra JSON and authentication audit disagree.")
    for row in results:
        if (
            not isinstance(row, dict)
            or set(row) != {"host", "port", "service", "login", "password"}
            or row.get("host") != "127.0.0.1"
            or type(row.get("port")) is not int
            or row["port"] != port
            or row.get("service") != "ssh"
            or row.get("login") != LAB_USERNAME
            or row.get("password") != "[REDACTED]"
        ):
            raise ValueError("Hydra credential evidence is unredacted or outside the scope.")
    summaries = re.findall(
        r"(?m)^1 of 1 target (?:successfully )?completed, ([0-9]+) "
        r"valid credentials? found[ \t]*$",
        console,
    )
    finishes = re.findall(r"(?m)^Hydra \([^\r\n]+\) finished at [^\r\n]+$", console)
    credentials = re.findall(
        r"(?m)^\[([0-9]+)\]\[ssh\][ \t]+host: ([^\s]+)[ \t]+"
        r"login: ([^\s]+)[ \t]+credential: (.*)$",
        console,
    )
    expected = [(str(port), "127.0.0.1", LAB_USERNAME, "[REDACTED]")] if accepted else []
    if (
        summaries != [str(accepted)]
        or len(finishes) != 1
        or not console.rstrip().endswith(finishes[0])
        or credentials != expected
        or len(re.findall(r"credential:", console)) != accepted
        or not re.search(r"(?m)^Hydra v9\.5\b", console)
        or re.search(
            r"\[ERROR\]|timed out|Writing restore file|aborted|\bpassword\b|\bpasswd\b",
            console,
            re.IGNORECASE,
        )
    ):
        raise ValueError("Hydra console is incomplete, unredacted or contradictory.")


def parse_hydra_envelope(output, *, source_id, tool_version):
    if not output or len(output) > _MAX_OUTPUT:
        return _inconclusive("Hydra evidence is empty or exceeds its limit.")
    if not source_id.strip() or len(source_id) > 200 or tool_version != SUPPORTED_VERSION:
        return _inconclusive("Hydra evidence provenance/version is unsupported.")
    try:
        envelope = _load_json(output.decode("utf-8"))
        if not isinstance(envelope, dict) or envelope.get("format") != "hydra-lab-envelope-v1":
            raise ValueError("Unsupported Hydra evidence envelope.")
        for key in ("console", "hydra"):
            value = envelope.get(key)
            if not isinstance(value, str) or not value:
                raise ValueError("Missing Hydra source evidence.")
            if hashlib.sha256(value.encode("utf-8")).hexdigest() != envelope.get(key + "_sha256"):
                raise ValueError("Hydra source hash does not match.")
        completion = envelope.get("completion")
        if not isinstance(completion, dict) or completion.get("scenario") not in LAB_TARGETS:
            raise ValueError("Missing fixed laboratory completion.")
        target = LAB_TARGETS[completion["scenario"]]
        port = target.ports[0]
        if (
            completion.get("tool") != "hydra"
            or completion.get("tool_version") != tool_version
            or type(completion.get("tool_exit_code")) is not int
            or completion["tool_exit_code"] != 0
            or completion.get("target") != target.address
            or type(completion.get("port")) is not int
            or completion["port"] != port
            or completion.get("normal_end") is not True
            or type(completion.get("attempt_limit")) is not int
            or completion["attempt_limit"] != 3
            or completion.get("secret_redacted") is not True
            or completion.get("canaries_absent") is not True
            or type(completion.get("secret_values_checked")) is not int
            or completion["secret_values_checked"] not in {3, 4}
        ):
            raise ValueError("Hydra completion is invalid or not redacted.")
        accepted = _validate_audit(envelope.get("audit"), completion)
        _validate_sources(envelope["console"], _load_json(envelope["hydra"]), port, accepted)
        endpoint = f"ssh://127.0.0.1:{port}"
        explanation = (
            "Hydra reported an accepted credential for the dedicated ephemeral lab account; "
            "the SSH server authentication audit independently corroborates the acceptance. "
            "No shell, command, forwarding or file-transfer access was tested or permitted."
            if accepted
            else "The completed SSH test exhausted exactly three generated candidates without an "
            "accepted credential. This limited result does not establish credential strength "
            "or the security of an SSH service."
        )
        explanation += (
            f" Verified {completion['attempts']} authentication attempts and {accepted} "
            f"accepted credential(s), with normal Hydra exit 0. Console SHA-256: "
            f"{envelope['console_sha256']}; Hydra JSON SHA-256: {envelope['hydra_sha256']}. "
            f"The helper checked {completion['secret_values_checked']} generated secret values "
            "for absence after redaction; no secret value or secret-derived hash is retained. "
            "Observation timestamp is the UTC interpretation time."
        )
        record = Finding(
            title="SSH credential accepted for the dedicated lab account"
            if accepted
            else "No SSH credential accepted from the bounded candidate list",
            tool_name="hydra",
            tool_version=tool_version,
            target=target.address,
            location=f"{endpoint}; account={LAB_USERNAME}",
            category="SSH authentication" if accepted else "SSH authentication test observation",
            evidence=(
                f"Dedicated ephemeral lab account: {LAB_USERNAME}; endpoint: {endpoint}\n"
                f"Audited attempts: {completion['attempts']}; accepted: {accepted}; "
                "candidate limit: 3; credential values: [REDACTED]\n"
                f"Console SHA-256: {envelope['console_sha256']}\n"
                f"Hydra JSON SHA-256: {envelope['hydra_sha256']}"
            ),
            source_id=f"{source_id}#hydra=ssh;port={port};account={LAB_USERNAME}",
            observed_at=datetime.now(UTC).isoformat(),
            severity="Medium" if accepted else "Informational",
            severity_basis=(
                "One bounded-list credential enabled authentication to a dedicated ephemeral "
                "lab account. Impact is limited to authentication; all SSH session channels "
                "were denied and no production credential strength was assessed."
                if accepted
                else "No accepted credential among three candidates; this limited observation "
                "cannot establish credential strength."
            ),
            confidence="Tool-reported with matching SSH authentication audit",
            recommendation=(
                "For an applicable real service, use unique strong credentials or key-based "
                "authentication and enforce authentication rate limits; validate separately "
                "within its authorized scope."
            ),
            verification_status="tool_observed",
        )
        return ParsedResult(
            Conclusion.DETECTED if accepted else Conclusion.NOT_DETECTED,
            explanation,
            findings=(record,) if accepted else (),
            observations=() if accepted else (record,),
        )
    except (UnicodeError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return _inconclusive(
            "Hydra completion, redacted sources or authentication audit is invalid or incomplete."
        )


class HydraAdapter:
    name = "hydra"
    profile = PROFILES["hydra-ssh"]
    targets = tuple(LAB_TARGETS.values())
    parser_version = "hydra-lab-envelope-1"

    def __init__(self):
        _validate_runtime()
        with tempfile.TemporaryDirectory(prefix="toolkit-hydra-version-") as directory:
            result = run_command(CommandSpec(HYDRA, ("-h",), 5, 16_384), Path(directory))
        # The inspected 9.5 executable exits 255 for -h. The runner labels that
        # nonzero exit failed/partial; this exact bounded help outcome is expected,
        # unlike timeout, truncation, cleanup uncertainty or an actual scan error.
        match = re.search(r"(?m)^Hydra v([0-9]+\.[0-9]+)\b", result.output)
        if (
            result.state != "failed"
            or result.exit_code != 255
            or result.reason != "Command exited with a nonzero status."
            or not result.cleanup_confirmed
            or not match
            or match.group(1) != SUPPORTED_VERSION
            or "Syntax:" not in result.output
        ):
            raise ValueError("The supported installed Hydra version could not be verified.")
        self.version = match.group(1)

    def build_command(self, target, profile, work_dir):
        _validate_runtime()
        modes = [name for name, approved in LAB_TARGETS.items() if target == approved]
        if len(modes) != 1 or profile != self.profile:
            raise ValueError("Only a fixed isolated Hydra laboratory target/profile is supported.")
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
                str(SYSTEM_PYTHON),
                str(LAB_HELPER),
                "--outer-netns",
                outer_netns,
                f"--hydra-{modes[0]}",
            ),
            self.profile.timeout_seconds,
            self.profile.max_output_bytes,
            structured_output_name="hydra.json",
        )

    def parse(self, output, *, source_id, tool_version):
        if tool_version != self.version:
            return _inconclusive("Recorded and installed Hydra versions do not agree.")
        return parse_hydra_envelope(output, source_id=source_id, tool_version=tool_version)
