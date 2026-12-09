"""Pure, exact aggregation of saved evidence; never executes or rereads a tool file.

Counts are unique evidence groups and their distinct recorded occurrences within
the supplied scan selection. Classification differences never disappear during
deduplication, and execution failures remain visible alongside partial evidence.
"""

import hashlib
import json
import re
from copy import deepcopy

TOOLS = ("nmap", "nikto", "sqlmap", "hydra")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational", "Unknown")
KINDS = ("finding", "observation")
MAX_SCANS = 100
MAX_SCAN_BYTES = 1_048_576
_STATES = {"queued", "running", "completed", "failed", "cancelled", "timed_out", "interrupted"}
_CONCLUSIONS = {"detected", "not_detected", "inconclusive", "not_tested"}
_COMMON = (
    "title",
    "tool_name",
    "target",
    "location",
    "category",
    "severity",
    "severity_basis",
    "confidence",
    "recommendation",
    "references",
    "verification_status",
)
_REQUIRED = (
    "title",
    "tool_name",
    "target",
    "location",
    "category",
    "evidence",
    "source_id",
    "tool_version",
    "observed_at",
)
_DEFAULTS = {
    "severity": "Unknown",
    "severity_basis": "Not assessed",
    "confidence": "Unknown",
    "recommendation": "",
    "references": [],
    "verification_status": "unverified",
}


def _canonical(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def _digest(value):
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _scope(scan):
    snapshot = getattr(scan, "target_snapshot", {})
    if not isinstance(snapshot, dict):
        raise ValueError("Stored target snapshot is invalid.")
    result = {}
    for name in ("kind", "address", "path"):
        if name in snapshot:
            if not isinstance(snapshot[name], str):
                raise ValueError("Stored target snapshot is invalid.")
            result[name] = snapshot[name]
    if "ports" in snapshot:
        ports = snapshot["ports"]
        if not isinstance(ports, list | tuple) or any(
            type(port) is not int or not 1 <= port <= 65535 for port in ports
        ):
            raise ValueError("Stored target snapshot is invalid.")
        result["ports"] = list(ports)
    return result


def _provenance(value):
    """Publish content identity, never filenames, paths, tokens or arbitrary metadata."""
    if not isinstance(value, dict):
        raise ValueError("Stored provenance is invalid.")
    result = {}
    for name in ("format", "sha256", "redacted", "synthetic", "bytes"):
        if name not in value:
            continue
        item = value[name]
        valid = (
            (name == "format" and item in ("xml", "json"))
            or (name == "sha256" and isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item))
            or (name in ("redacted", "synthetic") and type(item) is bool)
            or (name == "bytes" and type(item) is int and 0 <= item <= MAX_SCAN_BYTES)
        )
        if not valid:
            raise ValueError("Stored provenance is invalid.")
        result[name] = item
    return result


def _record(item, kind, scan, result, scope, provenance, structured):
    if not isinstance(item, dict) or any(
        not isinstance(item.get(key), str) or not item[key].strip() for key in _REQUIRED
    ):
        raise ValueError("Stored evidence has missing or invalid source fields.")
    if item["tool_name"] != scan.tool_name:
        raise ValueError("Stored evidence tool identity differs from its scan.")
    merged = {**_DEFAULTS, **item}
    if any(not isinstance(merged[key], str) for key in _COMMON if key != "references"):
        raise ValueError("Stored evidence classification is invalid.")
    if merged["severity"] not in SEVERITIES:
        raise ValueError("Stored evidence severity is unsupported.")
    references = merged["references"]
    identifiers = merged.get("source_identifiers", [])
    if any(
        not isinstance(value, list | tuple) or any(not isinstance(entry, str) for entry in value)
        for value in (references, identifiers)
    ):
        raise ValueError("Stored reference identifiers are invalid.")
    common = {name: deepcopy(merged[name]) for name in _COMMON}
    common["references"] = list(references)
    common.update(kind=kind, target_scope=deepcopy(scope))
    markers = " ".join(
        (
            item["source_id"],
            item["evidence"],
            item["tool_version"],
            scan.tool_name,
            str(getattr(scan, "profile_name", "")),
            *identifiers,
        )
    ).upper()
    source = {
        "scan_id": scan.id,
        "source_id": item["source_id"],
        "observed_at": item["observed_at"],
        "tool_version": item["tool_version"],
        "scan_tool_version": getattr(scan, "tool_version", None),
        "evidence": item["evidence"],
        "provenance": deepcopy(provenance),
        "execution_status": scan.status,
        "partial": result.partial,
        "conclusion": result.conclusion,
        "conclusion_basis": getattr(result, "conclusion_basis", ""),
        "parse_version": result.parser_version,
        "source_identifiers": list(identifiers),
        "synthetic": (
            structured.get("synthetic") is True
            or provenance.get("synthetic") is True
            or scan.tool_name == "runner-self-test"
            or any(marker in markers for marker in ("SYNTHETIC", "TEST_ONLY"))
        ),
    }
    return common, source


def aggregate_results(scans):
    """Aggregate ORM scans or equivalent read-only objects, within one explicit selection.

    Structured findings/observations are authoritative: the legacy relational
    Finding table stores both kinds and cannot safely recover a missing kind.
    Invalid records are excluded with an explicit unavailable-scans reason;
    valid partial evidence remains visible with its original execution metadata.
    """
    if not isinstance(scans, list | tuple) or len(scans) > MAX_SCANS:
        raise ValueError(f"Aggregate at most {MAX_SCANS} explicitly selected scans.")
    grouped, unavailable, scan_ids = {}, {}, set()
    for scan in scans:
        if type(scan.id) is not int or not 1 <= scan.id < 2**63:
            raise ValueError("Stored scan identifier is invalid.")
        scan_ids.add(scan.id)
        result = getattr(scan, "result", None)
        reasons = []
        if scan.status != "completed":
            reasons.append("Execution is not completed.")
        if result is None:
            reasons.append("No interpreted result is stored.")
        elif getattr(result, "partial", None) is True:
            reasons.append("The stored result is partial.")
        if result is not None and getattr(result, "conclusion", None) == "inconclusive":
            reasons.append("The stored security conclusion is inconclusive.")
        if result is not None:
            try:
                if (
                    scan.status not in _STATES
                    or not isinstance(scan.tool_name, str)
                    or type(result.partial) is not bool
                    or result.conclusion not in _CONCLUSIONS
                    or not isinstance(result.parser_version, str | type(None))
                    or not isinstance(getattr(result, "conclusion_basis", ""), str)
                ):
                    raise ValueError("Stored execution/result metadata is invalid.")
                if result.conclusion == "not_detected" and (
                    scan.status != "completed" or result.partial
                ):
                    raise ValueError("Incomplete execution cannot establish non-detection.")
                structured = result.structured_output
                if not isinstance(structured, dict):
                    raise ValueError("Stored structured evidence is invalid.")
                if len(_canonical(structured).encode("utf-8")) > MAX_SCAN_BYTES:
                    raise ValueError("Stored evidence exceeds the per-scan display limit.")
                scope = _scope(scan)
                provenance = _provenance(structured.get("provenance", {}))
                if "findings" not in structured or "observations" not in structured:
                    raise ValueError(
                        "Stored evidence does not distinguish findings and observations."
                    )
                if result.conclusion == "detected" and not structured["findings"]:
                    reasons.append("Stored detection has no finding evidence.")
                for key, kind in (("findings", "finding"), ("observations", "observation")):
                    items = structured[key]
                    if not isinstance(items, list):
                        reasons.append("Stored evidence collection is invalid.")
                        continue
                    for item in items:
                        try:
                            common, source = _record(
                                item, kind, scan, result, scope, provenance, structured
                            )
                            if source["scan_tool_version"] not in (None, source["tool_version"]):
                                reasons.append("Stored source and scan tool versions differ.")
                            identity, occurrence = _digest(common), _digest(source)
                            if identity not in grouped:
                                grouped[identity] = {**common, "id": identity, "sources": {}}
                            grouped[identity]["sources"][occurrence] = source
                        except ValueError as exc:
                            reasons.append(str(exc))
            except (TypeError, AttributeError, UnicodeError, RecursionError):
                reasons.append("Stored structured evidence is invalid.")
            except ValueError as exc:
                # Only fixed validation strings are raised above; JSON failures
                # are replaced so arbitrary source text never becomes a diagnostic.
                reason = str(exc)
                reasons.append(
                    reason
                    if reason.startswith(("Stored ", "Incomplete "))
                    else "Stored structured evidence is invalid."
                )
        if reasons:
            entry = unavailable.setdefault(
                scan.id,
                {
                    "scan_id": scan.id,
                    "tool_name": scan.tool_name,
                    "execution_status": scan.status,
                    "partial": getattr(result, "partial", None),
                    "conclusion": getattr(result, "conclusion", None),
                    "reasons": [],
                },
            )
            entry["reasons"] = sorted(set((*entry["reasons"], *reasons)))
    groups = []
    for group in grouped.values():
        group["sources"] = sorted(
            group["sources"].values(),
            key=lambda source: (source["scan_id"], source["source_id"], _digest(source)),
        )
        group["occurrence_count"] = len(group["sources"])
        groups.append(group)
    groups.sort(
        key=lambda group: (
            group["kind"],
            group["tool_name"],
            group["target"],
            group["location"],
            group["title"],
            group["severity"],
            group["id"],
        )
    )
    return {
        "groups": groups,
        "counts": {
            "findings": sum(group["kind"] == "finding" for group in groups),
            "observations": sum(group["kind"] == "observation" for group in groups),
            "occurrences": sum(group["occurrence_count"] for group in groups),
        },
        "scan_count": len(scan_ids),
        "unavailable_scans": [unavailable[key] for key in sorted(unavailable)],
    }


def filter_results(groups, *, tool="", severity="", kind="", query=""):
    """Exact enum filters and a case-insensitive literal-text search; no HTML/regex."""
    if tool not in ("", *TOOLS) or severity not in ("", *SEVERITIES) or kind not in ("", *KINDS):
        raise ValueError("Choose a supported result tool, severity and kind.")
    if (
        not isinstance(query, str)
        or len(query) > 160
        or any(ord(character) < 32 or ord(character) == 127 for character in query)
    ):
        raise ValueError("Use a plain-text query of at most 160 characters without controls.")
    needle = query.strip().casefold()
    filtered = []
    for group in groups:
        if (tool and group["tool_name"] != tool) or (severity and group["severity"] != severity):
            continue
        if kind and group["kind"] != kind:
            continue
        searchable = [str(group[key]) for key in _COMMON]
        for source in group["sources"]:
            searchable.extend(
                str(source[key])
                for key in (
                    "evidence",
                    "source_id",
                    "tool_version",
                    "source_identifiers",
                    "conclusion_basis",
                )
            )
        if not needle or any(needle in value.casefold() for value in searchable):
            filtered.append(group)
    return filtered
