"""Fixed Nmap inventory inside the dedicated loopback-only network namespace.

Open ports are observations, not vulnerabilities. Parsing is deliberately limited
to the two built-in lab services; this is not a general-purpose Nmap XML importer.
"""

import os
import re
import stat
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree as ET

from toolkit.contracts import PROFILES, CommandSpec, Conclusion, Finding, ParsedResult, TargetSpec
from toolkit.runner import redact_text, run_command

NMAP = Path("/usr/bin/nmap")
UNSHARE = Path("/usr/bin/unshare")
LAB_HELPER = Path(__file__).resolve().parents[1] / "lab_runner.py"
LAB_TARGET = TargetSpec("network", "127.0.0.1", (18080, 18081))
_VERSION = re.compile(r"[0-9]+\.[0-9]+[A-Za-z0-9.+_-]*")
_STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
_MAX_XML = PROFILES["nmap-connect"].max_output_bytes


def _require_executable(path: Path, *, system: bool = False) -> None:
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("The required fixed laboratory executable is unavailable.")
    metadata = path.stat()
    if system and (
        metadata.st_uid != 0
        or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or os.access(path, os.W_OK)
    ):
        raise ValueError("System laboratory executables must be root-owned and not user-writable.")


def _validate_runtime() -> None:
    if sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ValueError("The Nmap laboratory adapter requires an ordinary Linux user.")
    for executable in (NMAP, UNSHARE):
        _require_executable(executable, system=True)
    _require_executable(Path(sys.executable).absolute())
    if not LAB_HELPER.is_file():
        raise ValueError("The fixed laboratory helper is unavailable.")


def _inconclusive(reason: str, observations=()) -> ParsedResult:
    return ParsedResult(
        Conclusion.INCONCLUSIVE,
        "Nmap output did not establish a complete laboratory inventory; no security conclusion.",
        observations=tuple(observations),
        partial=True,
        parse_error=reason,
    )


def _ports(text: str) -> set[int]:
    """Accept Nmap's compact two-port expression without expanding arbitrary ranges."""
    if text not in {"18080", "18081", "18080,18081", "18080-18081"}:
        raise ValueError("XML port scope is outside the built-in laboratory.")
    return {18080, 18081} if text in {"18080,18081", "18080-18081"} else {int(text)}


def _timestamp(value: str | None) -> str:
    if not value or not re.fullmatch(r"[0-9]{1,12}", value):
        raise ValueError("Missing or invalid XML observation timestamp.")
    try:
        return datetime.fromtimestamp(int(value), UTC).isoformat()
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError("Invalid XML observation timestamp.") from exc


def _attribute(node, name: str) -> str:
    value = node.get(name, "") if node is not None else ""
    if len(value) > 512 or any(ord(character) < 32 for character in value):
        raise ValueError("Invalid or oversized service evidence.")
    return value


def _observations(root, source_id: str, tool_version: str) -> tuple[Finding, ...]:
    scans = root.findall("scaninfo")
    if (
        len(scans) != 1
        or scans[0].get("type") != "connect"
        or scans[0].get("protocol") != "tcp"
        or scans[0].get("numservices") != "2"
        or _ports(scans[0].get("services", "")) != set(LAB_TARGET.ports)
    ):
        raise ValueError("XML scan protocol or ports do not match the fixed profile.")
    hosts = root.findall("host")
    if len(hosts) != 1:
        raise ValueError("XML must contain exactly one built-in laboratory host.")
    host = hosts[0]
    addresses = host.findall("address")
    if (
        len(addresses) != 1
        or addresses[0].get("addrtype") != "ipv4"
        or addresses[0].get("addr") != LAB_TARGET.address
    ):
        raise ValueError("XML target does not match the built-in laboratory.")
    statuses = host.findall("status")
    if len(statuses) != 1 or statuses[0].get("state") != "up":
        raise ValueError("The laboratory host is not reported up.")
    observed_at = _timestamp(host.get("endtime") or host.get("starttime") or root.get("start"))
    containers = host.findall("ports")
    if len(containers) != 1:
        raise ValueError("XML port inventory is missing or ambiguous.")
    ports = containers[0]
    records = {}
    for port in ports.findall("port"):
        value = port.get("portid", "")
        if value not in {"18080", "18081"} or port.get("protocol") != "tcp":
            raise ValueError("XML port is outside the built-in TCP laboratory scope.")
        number = int(value)
        states, services = port.findall("state"), port.findall("service")
        if number in records or len(states) != 1 or len(services) > 1:
            raise ValueError("Duplicate or ambiguous XML port evidence.")
        state = states[0].get("state")
        if state not in _STATES:
            raise ValueError("Unknown XML port state.")
        service = services[0] if services else None
        records[number] = (state, service, ET.tostring(port, encoding="unicode"))
    extra = ports.findall("extraports")
    if extra:
        if len(extra) != 1 or extra[0].get("state") not in _STATES:
            raise ValueError("Ambiguous aggregate XML port states.")
        remaining = set(LAB_TARGET.ports) - set(records)
        if not remaining or extra[0].get("count") != str(len(remaining)):
            raise ValueError("Aggregate XML port count does not match missing ports.")
        for reason in extra[0].findall("extrareasons"):
            if reason.get("proto", "tcp") != "tcp":
                raise ValueError("Aggregate XML protocol is outside scope.")
            if reason.get("ports") and not _ports(reason.get("ports")) <= remaining:
                raise ValueError("Aggregate XML ports are outside scope.")
        for number in remaining:
            records[number] = (
                extra[0].get("state"),
                None,
                ET.tostring(extra[0], encoding="unicode"),
            )
    if set(records) != set(LAB_TARGET.ports):
        raise ValueError("XML does not account for both approved laboratory ports.")
    result = []
    for number, (state, service, evidence) in sorted(records.items()):
        name, product, version = (
            _attribute(service, key) for key in ("name", "product", "version")
        )
        details = f"TCP/{number}: {state}; service={name or 'unknown'}"
        if product:
            details += f"; product={product}"
        if version:
            details += f"; version={version}"
        result.append(
            Finding(
                title=details,
                tool_name="nmap",
                tool_version=tool_version,
                target=LAB_TARGET.address,
                location=f"{LAB_TARGET.address}:{number}/tcp",
                category="Service inventory",
                evidence=redact_text(f"{details}\nNmap XML evidence: {evidence}"),
                source_id=f"{source_id}#host=127.0.0.1;tcp={number}",
                observed_at=observed_at,
                severity="Informational",
                severity_basis="Port state and service identification are not vulnerabilities.",
                confidence="Tool-reported; service identity is not independently verified",
                recommendation="Review whether the observed service is intended in the lab scope.",
                verification_status="tool_observed",
            )
        )
    return tuple(result)


def parse_nmap_xml(output: bytes, *, source_id: str, tool_version: str) -> ParsedResult:
    """Parse bounded evidence. Unsafe/foreign XML never yields observations."""
    if not output or len(output) > _MAX_XML:
        return _inconclusive("XML output is empty or exceeds the size limit.")
    if not source_id.strip() or len(source_id) > 200 or not _VERSION.fullmatch(tool_version):
        return _inconclusive("Missing or invalid output provenance.")
    try:
        text = output.decode("utf-8-sig")
        # Nmap emits this harmless declaration. DTD subsets, external identifiers
        # and entities are refused before ElementTree sees the document.
        text, count = re.subn(r"<!DOCTYPE\s+nmaprun\s*>", "", text)
        if count > 1 or re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
            return _inconclusive("XML entity and external/internal DTD declarations are forbidden.")
        root = ET.fromstring(text)
        if root.tag != "nmaprun" or root.get("scanner") != "nmap":
            return _inconclusive("XML is not an Nmap run.")
        if root.get("version") != tool_version:
            return _inconclusive("XML version does not match the recorded executable version.")
        if sum(1 for _ in root.iter()) > 4096:
            return _inconclusive("XML structure exceeds the parser limit.")
        observations = _observations(root, source_id, tool_version)
        stats = root.findall("runstats")
        if len(stats) != 1:
            return _inconclusive("XML completion statistics are missing.", observations)
        finished, hosts = stats[0].findall("finished"), stats[0].findall("hosts")
        if (
            len(finished) != 1
            or finished[0].get("exit") != "success"
            or len(hosts) != 1
            or any(
                hosts[0].get(key) != value
                for key, value in {"up": "1", "down": "0", "total": "1"}.items()
            )
        ):
            return _inconclusive(
                "XML does not confirm successful complete execution.", observations
            )
        _timestamp(finished[0].get("time"))
        return ParsedResult(
            Conclusion.NOT_TESTED,
            "Completed laboratory port/service inventory. Port states and service versions "
            "are observations, not vulnerabilities; no vulnerability test was performed.",
            observations=observations,
        )
    except (UnicodeError, ET.ParseError, ValueError, TypeError):
        return _inconclusive("XML is malformed, incomplete or outside the fixed laboratory scope.")


class NmapAdapter:
    targets = (LAB_TARGET,)
    name = "nmap"
    profile = PROFILES["nmap-connect"]
    parser_version = "nmap-lab-xml-1"

    def __init__(self):
        _validate_runtime()
        with tempfile.TemporaryDirectory(prefix="toolkit-nmap-version-") as directory:
            result = run_command(CommandSpec(NMAP, ("--version",), 5, 8192), Path(directory))
        match = re.search(r"(?m)^Nmap version ([0-9]+\.[0-9]+[A-Za-z0-9.+_-]*)\b", result.output)
        if (
            result.state != "completed"
            or result.partial
            or not result.cleanup_confirmed
            or not match
        ):
            raise ValueError("The installed Nmap version could not be verified.")
        self.version = match.group(1)

    def build_command(self, target, profile, work_dir):
        _validate_runtime()
        if target != LAB_TARGET or profile != self.profile:
            raise ValueError("Only the fixed isolated laboratory target/profile is supported.")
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
                "--scan",
            ),
            self.profile.timeout_seconds,
            self.profile.max_output_bytes,
            structured_output_name="nmap.xml",
        )

    def parse(self, output, *, source_id, tool_version):
        if tool_version != self.version:
            return _inconclusive("Recorded adapter and executable versions do not agree.")
        return parse_nmap_xml(output, source_id=source_id, tool_version=tool_version)
