"""Synthetic SQLMap evidence and mocked probes only; never an actual scan."""

import hashlib
import json
import sys
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

import pytest

from toolkit.adapters import sqlmap
from toolkit.contracts import PROFILES, Conclusion, TargetSpec
from toolkit.runner import RunOutcome


@pytest.fixture
def mocked_probe(monkeypatch, tmp_path):
    probes = []
    monkeypatch.setattr(sqlmap, "_validate_runtime", lambda: None)
    monkeypatch.setattr(sqlmap, "SYSTEM_PYTHON", tmp_path / "python3")
    monkeypatch.setattr(sqlmap, "SQLMAP_SCRIPT", tmp_path / "sqlmap.py")
    monkeypatch.setattr(sqlmap, "UNSHARE", tmp_path / "unshare")

    def probe(spec, directory):
        probes.append((spec, directory))
        return RunOutcome(
            "completed",
            0,
            "1.8.7#stable\n[05:44:37] [WARNING] your sqlmap version is outdated\n",
            False,
            None,
            1,
        )

    monkeypatch.setattr(sqlmap, "run_command", probe)
    return probes


def test_version_probe_is_fixed_bounded_and_accepts_observed_outdated_warning(mocked_probe):
    adapter = sqlmap.SQLMapAdapter()
    assert adapter.version == "1.8.7#stable" and adapter.profile == PROFILES["sqlmap-get"]
    spec, directory = mocked_probe[0]
    assert spec.executable == sqlmap.SYSTEM_PYTHON
    assert spec.arguments == (str(sqlmap.SQLMAP_SCRIPT), "--version")
    assert spec.timeout_seconds == 5 and spec.max_output_bytes == 8192
    assert len(mocked_probe) == 1 and not directory.exists()


@pytest.mark.parametrize("failure", ["failed", "partial", "unknown", "unsupported", "cleanup"])
def test_probe_failure_does_not_guess_version(mocked_probe, monkeypatch, failure):
    outcome = RunOutcome("completed", 0, "1.8.7#stable\n", False, None, 1)
    changes = {
        "failed": {"state": "failed"},
        "partial": {"partial": True},
        "unknown": {"output": "SQLMap version unknown"},
        "unsupported": {"output": "1.9.0#stable\n"},
        "cleanup": {"cleanup_confirmed": False},
    }
    outcome = replace(outcome, **changes[failure])
    monkeypatch.setattr(sqlmap, "run_command", lambda *_: outcome)
    with pytest.raises(ValueError, match="version could not be verified"):
        sqlmap.SQLMapAdapter()


@pytest.mark.parametrize("case", ["vulnerable", "fixed"])
def test_command_selects_only_the_fixed_helper_mode(mocked_probe, monkeypatch, tmp_path, case):
    links = []

    def readlink(path):
        links.append(path)
        return "net:[4026531840]"

    monkeypatch.setattr(sqlmap.os, "readlink", readlink)
    adapter = sqlmap.SQLMapAdapter()
    command = adapter.build_command(sqlmap.LAB_TARGETS[case], adapter.profile, tmp_path)
    assert command.executable == sqlmap.UNSHARE
    assert command.arguments == (
        "--user",
        "--map-current-user",
        "--net",
        "--keep-caps",
        str(Path(sys.executable).absolute()),
        str(sqlmap.LAB_HELPER),
        "--outer-netns",
        "net:[4026531840]",
        f"--sqlmap-{case}",
    )
    assert command.structured_output_name == "sqlmap.json"
    assert command.timeout_seconds == 180 and command.max_output_bytes == 1_048_576
    assert links == ["/proc/self/ns/net"] and len(mocked_probe) == 1
    assert "?" not in sqlmap.LAB_TARGETS[case].address


@pytest.mark.parametrize(
    "target",
    [
        TargetSpec("web", "http://127.0.0.2:18080/sql/vulnerable", (18080,), "/sql/vulnerable"),
        TargetSpec(
            "web", "http://127.0.0.1:18080/sql/vulnerable?id=1", (18080,), "/sql/vulnerable"
        ),
        TargetSpec("web", "http://127.0.0.1:18080/sql/other", (18080,), "/sql/other"),
        TargetSpec("web", "http://127.0.0.1:18080/sql/fixed", (18081,), "/sql/fixed"),
        TargetSpec("web", "http://127.0.0.1:18080/sql/fixed", (18080,), "/sql/vulnerable"),
        TargetSpec("network", "127.0.0.1", (18080,), ""),
    ],
)
def test_nonfixed_target_is_rejected_before_execution(mocked_probe, tmp_path, target):
    adapter = sqlmap.SQLMapAdapter()
    with pytest.raises(ValueError, match="fixed isolated SQLMap"):
        adapter.build_command(target, adapter.profile, tmp_path)


def test_changed_profile_or_invalid_namespace_is_rejected(mocked_probe, monkeypatch, tmp_path):
    adapter = sqlmap.SQLMapAdapter()
    with pytest.raises(ValueError, match="fixed isolated SQLMap"):
        adapter.build_command(
            sqlmap.LAB_TARGETS["fixed"], replace(adapter.profile, max_ports=2), tmp_path
        )
    monkeypatch.setattr(sqlmap.os, "readlink", lambda _: "net:[1] --unsafe")
    with pytest.raises(ValueError, match="namespace identity is invalid"):
        adapter.build_command(sqlmap.LAB_TARGETS["fixed"], adapter.profile, tmp_path)


@pytest.mark.parametrize(("platform", "uid"), [("win32", 1000), ("linux", 0)])
def test_nonroot_linux_is_required(monkeypatch, platform, uid):
    monkeypatch.setattr(sqlmap.sys, "platform", platform)
    monkeypatch.setattr(sqlmap.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.setattr(sqlmap, "run_command", lambda *_: pytest.fail("unsupported probe executed"))
    with pytest.raises(ValueError, match="ordinary Linux user"):
        sqlmap.SQLMapAdapter()


def test_missing_executable_prevents_probe(monkeypatch, tmp_path):
    monkeypatch.setattr(sqlmap.sys, "platform", "linux")
    monkeypatch.setattr(sqlmap.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(sqlmap, "SQLMAP", tmp_path / "absent-sqlmap")
    monkeypatch.setattr(
        sqlmap, "run_command", lambda *_: pytest.fail("missing executable executed")
    )
    with pytest.raises(ValueError, match="unavailable"):
        sqlmap.SQLMapAdapter()


def fixture_envelope(scenario="vulnerable"):
    """Authored SYNTHETIC evidence; random tool output is never copied here as a fixture."""
    base = sqlmap.LAB_TARGETS[scenario].address
    values = ["1", "1 AND 4444=4444", "1 AND 4444=4445"]
    har, audit = {"log": {"version": "1.2", "entries": []}}, []
    for index, value in enumerate(values):
        body = (
            "SYNTHETIC_PUBLIC_ITEM"
            if index == 0 or (scenario == "vulnerable" and index == 1)
            else "SYNTHETIC_NO_ITEMS"
        )
        url = base + "?id=" + quote(value, safe="")
        har["log"]["entries"].append(
            {
                "request": {
                    "method": "GET",
                    "url": url,
                    "headers": [{"name": "Host", "value": "127.0.0.1:18080"}],
                    "cookies": [],
                },
                "response": {"status": 200, "redirectURL": "", "content": {"text": body}},
            }
        )
        audit.append(
            {
                "method": "GET",
                "url": url,
                "status": 200,
                "response_sha256": hashlib.sha256(body.encode()).hexdigest(),
                "response_bytes": len(body),
            }
        )
    console = (
        "SYNTHETIC TEST ONLY\n[05:53:27] [INFO] testing "
        "'AND boolean-based blind - WHERE or HAVING clause'\n"
    )
    if scenario == "vulnerable":
        console += (
            "sqlmap identified the following injection point(s) "
            "with a total of 3 HTTP(s) requests:\n"
            "---\nParameter: id (GET)\n    Type: boolean-based blind\n"
            "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
            "    Payload: id=1 AND 4444=4444\n---\n"
            "do you want to exploit this SQL injection? [Y/n] N\n"
        )
    else:
        console += "[05:53:28] [ERROR] all tested parameters do not appear to be injectable.\n"
    console += "[*] ending @ 05:53:28 /2026-09-28/\n"
    envelope = {
        "format": "sqlmap-lab-envelope-v1",
        "console": console,
        "har": json.dumps(har),
        "audit": audit,
        "completion": {
            "tool": "sqlmap",
            "tool_version": "1.8.7#stable",
            "tool_exit_code": 0,
            "target": base + "?id=1",
            "scenario": scenario,
            "normal_end": True,
            "detection_only": True,
            "detection": "detected" if scenario == "vulnerable" else "not_detected",
            "requests": 3,
        },
    }
    return seal(envelope)


def seal(envelope):
    for key in ("console", "har"):
        envelope[key + "_sha256"] = hashlib.sha256(envelope[key].encode()).hexdigest()
    return envelope


def parse(envelope):
    return sqlmap.parse_sqlmap_envelope(
        json.dumps(envelope).encode(),
        source_id="SYNTHETIC_TEST_ONLY:sqlmap",
        tool_version="1.8.7#stable",
    )


def test_completed_boolean_finding_requires_corresponding_successful_http_evidence():
    result = parse(fixture_envelope())
    assert result.conclusion == Conclusion.DETECTED and result.parse_error is None
    assert len(result.findings) == 1 and not result.observations
    finding = result.findings[0]
    assert "Boolean" in finding.title and "boolean-based blind" in finding.evidence
    assert "id=1 AND 4444=4444" in finding.evidence
    assert finding.severity == "Medium" and "read-only" in finding.severity_basis
    assert finding.verification_status == "unverified"
    assert "No data extraction" in result.explanation
    assert "not independently discovered" in result.explanation
    assert "3 HTTP requests" in result.explanation


def test_specific_error_level_negative_is_limited_nondetection_after_verified_completion():
    result = parse(fixture_envelope("fixed"))
    assert result.conclusion == Conclusion.NOT_DETECTED and result.parse_error is None
    assert not result.findings and len(result.observations) == 1
    assert "limited result" in result.explanation


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("[*] ending @ 05:53:28 /2026-09-28/", ""),
        ("Parameter: id (GET)", "Parameter: other (GET)"),
        ("Type: boolean-based blind", "Type: time-based blind"),
        ("Payload: id=1 AND 4444=4444", "Payload: id=1 AND 5555=5555"),
        ("[Y/n] N", "[Y/n] Y"),
        ("[Y/n] N", "[Y/n] N\n[05:53:28] [INFO] actively fingerprinting SQLite"),
        ("---\nParameter", "[05:53:28] [ERROR] connection refused\n---\nParameter"),
        ("---\nParameter", "[05:53:28] [WARNING] time limit reached\n---\nParameter"),
    ],
)
def test_incomplete_other_technique_payload_or_post_detection_activity_is_inconclusive(
    before, after
):
    envelope = fixture_envelope()
    envelope["console"] = envelope["console"].replace(before, after)
    result = parse(seal(envelope))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial and result.parse_error
    assert not result.findings


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("normal_end", False),
        ("detection_only", False),
        ("tool_exit_code", 1),
        ("tool_exit_code", False),
        ("requests", 0),
        ("requests", True),
        ("tool_version", "unknown"),
        ("scenario", "outside"),
        ("detection", "not_detected"),
        ("target", "http://127.0.0.2:18080/sql/vulnerable?id=1"),
    ],
)
def test_unverified_completion_never_produces_a_security_verdict(key, value):
    envelope = fixture_envelope()
    envelope["completion"][key] = value
    result = parse(envelope)
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error


@pytest.mark.parametrize(
    "mode", ["missing", "error", "extra_parameter", "different_path", "bad_hash", "zero_body"]
)
def test_server_audit_must_account_for_every_exact_scoped_request(mode):
    envelope = fixture_envelope()
    if mode == "missing":
        envelope["audit"].pop()
    elif mode == "error":
        envelope["audit"][0]["status"] = 503
    elif mode == "extra_parameter":
        envelope["audit"][0]["url"] += "&other=1"
    elif mode == "different_path":
        envelope["audit"][0]["url"] = envelope["audit"][0]["url"].replace("vulnerable", "fixed")
    elif mode == "bad_hash":
        envelope["audit"][0]["response_sha256"] = "bad"
    else:
        envelope["audit"][0]["response_bytes"] = 0
    result = parse(envelope)
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error


@pytest.mark.parametrize(
    "mode", ["missing", "status", "method", "url", "body", "cookie", "auth", "redirect", "content"]
)
def test_har_must_match_server_requests_and_response_bodies(mode):
    envelope = fixture_envelope()
    har = json.loads(envelope["har"])
    first = har["log"]["entries"][0]
    if mode == "missing":
        har["log"]["entries"].pop()
    elif mode == "status":
        first["response"]["status"] = 302
    elif mode == "method":
        first["request"]["method"] = "POST"
    elif mode == "url":
        first["request"]["url"] = "http://outside.invalid/?id=1"
    elif mode == "body":
        first["request"]["postData"] = {"text": "id=1"}
    elif mode == "cookie":
        first["request"]["cookies"] = [{"name": "SYNTHETIC", "value": "TEST_ONLY"}]
    elif mode == "auth":
        first["request"]["headers"].append({"name": "Authorization", "value": "TEST_ONLY"})
    elif mode == "redirect":
        first["response"]["redirectURL"] = "http://outside.invalid/"
    else:
        first["response"]["content"]["text"] = "SYNTHETIC_MISMATCH"
    envelope["har"] = json.dumps(har)
    result = parse(seal(envelope))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error


@pytest.mark.parametrize("key", ["console", "har"])
def test_tampered_source_hash_is_rejected(key):
    envelope = fixture_envelope()
    envelope[key + "_sha256"] = "0" * 64
    assert parse(envelope).parse_error


@pytest.mark.parametrize(
    "output",
    [b"", b"not json", b"{}", b"\xff", b"x" * 1_048_577],
    ids=["empty", "plain_text", "empty_object", "non_utf8", "over_limit"],
)
def test_invalid_or_empty_output_is_inconclusive(output):
    result = sqlmap.parse_sqlmap_envelope(
        output, source_id="SYNTHETIC_TEST_ONLY", tool_version="1.8.7#stable"
    )
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error


def test_informal_warning_without_final_negative_never_establishes_nondetection():
    envelope = fixture_envelope("fixed")
    envelope["console"] = envelope["console"].replace(
        "[05:53:28] [ERROR] all tested parameters do not appear to be injectable.",
        "[05:53:28] [WARNING] GET parameter 'id' does not seem to be injectable",
    )
    assert parse(seal(envelope)).conclusion == Conclusion.INCONCLUSIVE
