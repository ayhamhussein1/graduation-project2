"""Conservative Nikto XML interpretation for the fixed, isolated HTTP lab only."""

import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from toolkit.adapters.nmap import LAB_HELPER, UNSHARE, _require_executable
from toolkit.contracts import PROFILES, CommandSpec, Conclusion, Finding, ParsedResult, TargetSpec
from toolkit.runner import redact_text, run_command

NIKTO = Path("/usr/bin/nikto")
PERL = Path("/usr/bin/perl")
NIKTO_SCRIPT = Path("/var/lib/nikto/nikto.pl")
NIKTO_CONFIG = Path("/etc/nikto.conf")
LAB_TARGET = TargetSpec("web", "http://127.0.0.1:18080/", (18080,), "/")
SUPPORTED_VERSION = "2.5.0"
_MAX_XML = PROFILES["nikto-web"].max_output_bytes
_DOCTYPE = '<!DOCTYPE niktoscans SYSTEM "/var/lib/nikto/docs/nikto.dtd">'


def _validate_runtime():
    if sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ValueError("The Nikto laboratory adapter requires an ordinary Linux user.")
    for executable in (NIKTO, PERL, UNSHARE):
        _require_executable(executable, system=True)
    for path in (NIKTO, PERL, NIKTO_SCRIPT, NIKTO_CONFIG, UNSHARE):
        resolved = path.resolve(strict=True)
        for installed in (resolved, *resolved.parents):
            metadata = installed.stat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o022 or os.access(installed, os.W_OK):
                raise ValueError("Nikto installation and configuration must not be user-writable.")
    for data_file in (NIKTO_SCRIPT, NIKTO_CONFIG):
        if not data_file.is_file() or not os.access(data_file, os.R_OK):
            raise ValueError("The fixed Nikto script or configuration is unavailable.")
    _require_executable(Path(sys.executable).absolute())
    if not LAB_HELPER.is_file():
        raise ValueError("The fixed laboratory helper is unavailable.")


def _inconclusive(reason, findings=(), observations=()):
    return ParsedResult(
        Conclusion.INCONCLUSIVE,
        "Incomplete or invalid Nikto output; no clean or confirmed exploitable conclusion.",
        findings=tuple(findings),
        observations=tuple(observations),
        partial=True,
        parse_error=reason,
    )


def _text(node, name, *, required=False, limit=8192):
    children = node.findall(name)
    if len(children) > 1 or (required and len(children) != 1):
        raise ValueError("Missing or duplicate XML evidence field.")
    value = "" if not children else "".join(children[0].itertext()).strip()
    if len(value) > limit or (required and not value):
        raise ValueError("Missing or oversized XML evidence field.")
    return value


def _integer(node, name):
    value = node.get(name, "")
    if not re.fullmatch(r"[0-9]{1,7}", value):
        raise ValueError("Invalid Nikto completion count.")
    return int(value)


def _references(text):
    references = []
    for value in re.split(r"\s*,\s*|\s+", text):
        if not value:
            continue
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or len(value) > 2048
        ):
            raise ValueError("Unsupported Nikto reference URL.")
        references.append(value)
    return tuple(references)


def _item(item, source_id, tool_version, observed_at):
    identifier, method = item.get("id", ""), item.get("method", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", identifier) or method not in {
        "GET",
        "HEAD",
        "OPTIONS",
    }:
        raise ValueError("Unexpected Nikto item identity or HTTP method.")
    description = _text(item, "description", required=True)
    uri = _text(item, "uri", required=True, limit=300)
    if uri != "/":
        raise ValueError("Nikto item path is outside the fixed laboratory scope.")
    for name in ("namelink", "iplink"):
        link = _text(item, name, limit=300)
        if link and link != LAB_TARGET.address:
            raise ValueError("Nikto item link is outside the fixed laboratory scope.")
    references = _references(_text(item, "references"))
    # The tool does not prove exploitability. Header omissions are potential
    # configuration findings; methods/banner notices stay informational.
    lower = description.lower()
    missing_header = any(
        header in lower
        for header in ("x-frame-options", "x-content-type-options", "content-security-policy")
    ) and any(word in lower for word in ("not present", "not set", "missing", "not defined"))
    observation = not missing_header
    title = "Potential header configuration issue: " if missing_header else "Nikto observation: "
    title += description[:240]
    evidence = redact_text(
        f"Nikto item {identifier}; method={method}; URI={uri}\n{description}\n"
        f"Source XML: {ET.tostring(item, encoding='unicode')}"
    )
    return observation, Finding(
        title=redact_text(title),
        tool_name="nikto",
        tool_version=tool_version,
        target=LAB_TARGET.address,
        location=f"{method} {LAB_TARGET.address}",
        category="HTTP header configuration" if missing_header else "HTTP service observation",
        evidence=evidence,
        source_id=f"{source_id}#nikto={identifier};method={method};uri=/",
        observed_at=observed_at,
        severity="Low" if missing_header else "Informational",
        severity_basis=(
            "Potential missing defensive header; deployment context and manual validation are "
            "required. This is not proof of an exploitable vulnerability."
            if missing_header
            else "A tool-reported HTTP property alone does not establish a vulnerability."
        ),
        confidence="Tool-reported; manual validation required",
        recommendation=(
            "Inspect the actual response and application needs before configuring this header."
            if missing_header
            else "Review whether the reported HTTP behavior is intended in the laboratory."
        ),
        references=references,
        verification_status="unverified",
    )


def _verified_completion(completion):
    if not isinstance(completion, dict) or completion.get("tool") != "nikto":
        raise ValueError("Missing helper-verified Nikto completion.")
    for key in ("tool_exit_code", "requests", "errors", "items", "hosts_tested"):
        if type(completion.get(key)) is not int:
            raise ValueError("Invalid helper completion counter.")
    if (
        completion["errors"] != 0
        or completion["hosts_tested"] != 1
        or not 1 <= completion["requests"] <= 100_000
        or not 0 <= completion["items"] <= 2048
        or completion["tool_exit_code"] != (1 if completion["items"] else 0)
    ):
        raise ValueError("Helper completion does not establish a normal, error-free scan.")
    return completion


def parse_nikto_xml(output, *, source_id, tool_version, completion=None):
    if not output or len(output) > _MAX_XML:
        return _inconclusive("Nikto XML is empty or exceeds its size limit.")
    if not source_id.strip() or len(source_id) > 200 or tool_version != SUPPORTED_VERSION:
        return _inconclusive("Nikto output provenance/version is unsupported.")
    try:
        completion = _verified_completion(completion)
        text = output.decode("utf-8-sig")
        if text.count(_DOCTYPE) > 1:
            return _inconclusive("Duplicate Nikto XML DTD declaration.")
        # The installed exporter names this fixed local DTD. Strip its declaration
        # before parsing; never resolve any local file, URL or entity declaration.
        text = text.replace(_DOCTYPE, "")
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
            return _inconclusive("Unsupported Nikto DTD or entity declaration.")
        root = ET.fromstring(text)
        if root.tag != "niktoscans" or sum(1 for _ in root.iter()) > 4096:
            return _inconclusive("Unexpected Nikto XML structure.")
        scans = root.findall("niktoscan")
        if len(scans) != 1:
            return _inconclusive("Exactly one Nikto laboratory scan is required.")
        scan = scans[0]
        if scan.get("version") != tool_version or scan.get("nxmlversion") != "1.2":
            return _inconclusive("Nikto XML/exporter version differs from the verified version.")
        # The verified 2.5.0 exporter writes header totals before updating them:
        # actual output had hoststest=0 and scanend in 1970. The one scandetails
        # element and independent helper summary determine scope/completion.
        if _integer(scan, "hoststest") not in {0, 1}:
            return _inconclusive("Unexpected Nikto exporter header counter.")
        details = scan.findall("scandetails")
        if len(details) != 1:
            return _inconclusive("Nikto scan details are absent or ambiguous.")
        detail = details[0]
        if (
            detail.get("targetip") != "127.0.0.1"
            or detail.get("targethostname") != "127.0.0.1"
            or detail.get("targetport") != "18080"
            or detail.get("siteip") != LAB_TARGET.address
            or detail.get("sitename") != LAB_TARGET.address
            or detail.get("hostheader", "127.0.0.1") not in {"127.0.0.1", "127.0.0.1:18080"}
        ):
            return _inconclusive("Nikto XML target differs from the fixed laboratory.")
        # Nikto's textual local timestamps do not identify their UTC offset. Use
        # a clearly described UTC interpretation time; preserve tool time below.
        observed_at = datetime.now(UTC).isoformat()
        findings, observations = [], []
        identities = set()
        for item in detail.findall("item"):
            informational, parsed = _item(item, source_id, tool_version, observed_at)
            if parsed.source_id in identities:
                raise ValueError("Duplicate Nikto evidence identity.")
            identities.add(parsed.source_id)
            (observations if informational else findings).append(parsed)
        statistics = detail.findall("statistics")
        if len(statistics) != 1:
            return _inconclusive("Nikto completion statistics are missing.", findings, observations)
        statistics = statistics[0]
        if (
            _integer(detail, "errors") != 0
            or _integer(detail, "checks") < 1
            or _integer(statistics, "itemstested") != _integer(detail, "checks")
            or _integer(statistics, "itemsfound") != len(identities)
            or completion["items"] != len(identities)
            or not statistics.get("endtime")
        ):
            return _inconclusive(
                "Nikto output reports incomplete/error execution.", findings, observations
            )
        return ParsedResult(
            Conclusion.DETECTED if findings else Conclusion.NOT_DETECTED,
            (
                "Potential header issues reported by the selected headers/httpoptions checks; "
                "manual validation is required and exploitability is not confirmed."
                if findings
                else "Selected headers/httpoptions checks reported no potential header finding; "
                "this limited result does not establish that the application is secure."
            )
            + " Observation timestamps are UTC interpretation times; tool-local completion time: "
            + str(statistics.get("endtime"))[:100]
            + f". Helper verified {completion['requests']} requests, 0 errors and 1 host; "
            + f"actual Nikto exit code {completion['tool_exit_code']}. "
            + "Stale XML hoststest/scanend headers are not completion evidence; XML check counts "
            + "describe the tool database, not actual HTTP request totals.",
            findings=tuple(findings),
            observations=tuple(observations),
        )
    except (UnicodeError, ET.ParseError, ValueError, TypeError):
        return _inconclusive("Nikto XML is malformed, incomplete or outside the fixed scope.")


def _unique_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate envelope field.")
        result[key] = value
    return result


def parse_nikto_envelope(output, *, source_id, tool_version):
    """Only the fixed helper emits this after checking normal stdout completion."""
    if not output or len(output) > _MAX_XML:
        return _inconclusive("Nikto envelope is empty or exceeds its limit.")
    try:
        envelope = json.loads(output.decode("utf-8"), object_pairs_hook=_unique_json_pairs)
        if not isinstance(envelope, dict) or envelope.get("format") != "nikto-xml-envelope-v1":
            raise ValueError("Unsupported helper envelope.")
        if not isinstance(envelope.get("xml"), str):
            raise ValueError("Missing complete XML source.")
        payload = envelope["xml"].encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        if envelope.get("xml_sha256") != digest:
            raise ValueError("XML source hash differs from the verified envelope.")
        completion = _verified_completion(envelope.get("completion"))
        result = parse_nikto_xml(
            payload, source_id=source_id, tool_version=tool_version, completion=completion
        )
        return ParsedResult(
            result.conclusion,
            result.explanation + f" Original XML SHA-256: {digest}.",
            findings=result.findings,
            observations=result.observations,
            partial=result.partial,
            parse_error=result.parse_error,
        )
    except (UnicodeError, ValueError, TypeError):
        return _inconclusive("Nikto helper envelope or verified completion is invalid.")


class NiktoAdapter:
    targets = (LAB_TARGET,)
    name = "nikto"
    profile = PROFILES["nikto-web"]
    parser_version = "nikto-lab-xml-1"

    def __init__(self):
        _validate_runtime()
        with tempfile.TemporaryDirectory(prefix="toolkit-nikto-version-") as directory:
            result = run_command(
                CommandSpec(
                    PERL,
                    (str(NIKTO_SCRIPT), "-config", str(NIKTO_CONFIG), "-Version"),
                    5,
                    8192,
                ),
                Path(directory),
            )
        match = re.search(r"(?m)^Nikto ([0-9]+\.[0-9]+\.[0-9]+)\b", result.output)
        if (
            result.state != "completed"
            or result.partial
            or not result.cleanup_confirmed
            or not match
            or match.group(1) != SUPPORTED_VERSION
        ):
            raise ValueError("The supported installed Nikto version could not be verified.")
        self.version = match.group(1)

    def build_command(self, target, profile, work_dir):
        _validate_runtime()
        if target != LAB_TARGET or profile != self.profile:
            raise ValueError(
                "Only the fixed isolated Nikto laboratory target/profile is supported."
            )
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
                "--nikto-scan",
            ),
            self.profile.timeout_seconds,
            self.profile.max_output_bytes,
            structured_output_name="nikto.json",
        )

    def parse(self, output, *, source_id, tool_version):
        if tool_version != self.version:
            return _inconclusive("Recorded and installed Nikto versions do not agree.")
        return parse_nikto_envelope(output, source_id=source_id, tool_version=tool_version)
