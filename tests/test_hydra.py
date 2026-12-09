"""Synthetic Hydra evidence and mocked help probes; no authentication attempts."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from toolkit.adapters import hydra
from toolkit.contracts import PROFILES, Conclusion, TargetSpec
from toolkit.runner import RunOutcome

HELP = RunOutcome(
    "failed",
    255,
    "Hydra v9.5 (synthetic help)\nSyntax: hydra [options]\n",
    True,
    "Command exited with a nonzero status.",
    1,
)


@pytest.fixture
def mocked_probe(monkeypatch, tmp_path):
    probes = []
    monkeypatch.setattr(hydra, "_validate_runtime", lambda: None)
    for name in ("HYDRA", "UNSHARE", "SYSTEM_PYTHON"):
        monkeypatch.setattr(hydra, name, tmp_path / name.lower())

    def probe(spec, directory):
        probes.append((spec, directory))
        return HELP

    monkeypatch.setattr(hydra, "run_command", probe)
    return probes


def test_help_probe_accepts_only_known_bounded_nonzero_help(mocked_probe):
    adapter = hydra.HydraAdapter()
    assert adapter.version == "9.5" and adapter.profile == PROFILES["hydra-ssh"]
    spec, directory = mocked_probe[0]
    assert spec.executable == hydra.HYDRA and spec.arguments == ("-h",)
    assert spec.timeout_seconds == 5 and spec.max_output_bytes == 16_384
    assert len(mocked_probe) == 1 and not directory.exists()


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "timed_out"},
        {"state": "completed", "exit_code": 0},
        {"exit_code": 1},
        {"reason": "Output limit exceeded."},
        {"cleanup_confirmed": False},
        {"output": "Hydra v9.6\nSyntax: hydra\n"},
        {"output": "Hydra v9.5\n"},
        {"output": "Unknown version\nSyntax: hydra\n"},
    ],
)
def test_probe_cannot_mistake_failure_or_unknown_version_for_help(
    mocked_probe, monkeypatch, changes
):
    monkeypatch.setattr(hydra, "run_command", lambda *_: replace(HELP, **changes))
    with pytest.raises(ValueError, match="version could not be verified"):
        hydra.HydraAdapter()


@pytest.mark.parametrize("case", ["success", "exhausted"])
def test_command_uses_system_python_and_exact_isolated_helper(
    mocked_probe, monkeypatch, tmp_path, case
):
    monkeypatch.setattr(hydra.os, "readlink", lambda _: "net:[4026531840]")
    adapter = hydra.HydraAdapter()
    command = adapter.build_command(hydra.LAB_TARGETS[case], adapter.profile, tmp_path)
    assert command.executable == hydra.UNSHARE
    assert command.arguments == (
        "--user",
        "--map-current-user",
        "--net",
        "--keep-caps",
        str(hydra.SYSTEM_PYTHON),
        str(hydra.LAB_HELPER),
        "--outer-netns",
        "net:[4026531840]",
        f"--hydra-{case}",
    )
    assert command.structured_output_name == "hydra.json"
    assert command.timeout_seconds == 60 and command.max_output_bytes == 1_048_576
    assert command.secret_values == () and len(mocked_probe) == 1


@pytest.mark.parametrize(
    "target",
    [
        TargetSpec("ssh", "127.0.0.2", (18022,)),
        TargetSpec("ssh", "127.0.0.1", (22,)),
        TargetSpec("ssh", "127.0.0.1", (18022, 18023)),
        TargetSpec("ssh", "127.0.0.1", (18022,), "/shell"),
        TargetSpec("network", "127.0.0.1", (18022,)),
    ],
)
def test_arbitrary_target_rejected_before_execution(mocked_probe, tmp_path, target):
    adapter = hydra.HydraAdapter()
    with pytest.raises(ValueError, match="fixed isolated Hydra"):
        adapter.build_command(target, adapter.profile, tmp_path)


def test_changed_profile_relative_directory_invalid_namespace_rejected(
    mocked_probe, monkeypatch, tmp_path
):
    adapter = hydra.HydraAdapter()
    target = hydra.LAB_TARGETS["success"]
    with pytest.raises(ValueError, match="fixed isolated Hydra"):
        adapter.build_command(target, replace(adapter.profile, max_attempts=7), tmp_path)
    with pytest.raises(ValueError, match="absolute private"):
        adapter.build_command(target, adapter.profile, Path("relative"))
    monkeypatch.setattr(hydra.os, "readlink", lambda _: "net:[1] --unsafe")
    with pytest.raises(ValueError, match="namespace identity is invalid"):
        adapter.build_command(target, adapter.profile, tmp_path)


@pytest.mark.parametrize(("platform", "uid"), [("win32", 1000), ("linux", 0)])
def test_linux_nonroot_required_before_probe(monkeypatch, platform, uid):
    monkeypatch.setattr(hydra.sys, "platform", platform)
    monkeypatch.setattr(hydra.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.setattr(hydra, "run_command", lambda *_: pytest.fail("invalid probe"))
    with pytest.raises(ValueError, match="ordinary Linux user"):
        hydra.HydraAdapter()


def test_missing_tool_prevents_probe(monkeypatch, tmp_path):
    monkeypatch.setattr(hydra.sys, "platform", "linux")
    monkeypatch.setattr(hydra.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(hydra, "HYDRA", tmp_path / "missing")
    monkeypatch.setattr(hydra, "run_command", lambda *_: pytest.fail("missing probe"))
    with pytest.raises(ValueError, match="unavailable"):
        hydra.HydraAdapter()


def fixture_envelope(scenario="success", *, accepted=None):
    """Authored SYNTHETIC redacted source; no copied actual scan or credential values."""
    accepted = scenario == "success" if accepted is None else accepted
    port = hydra.LAB_TARGETS[scenario].ports[0]
    count = 2 if accepted else 3
    console = "Hydra v9.5 (SYNTHETIC fixture)\n"
    if accepted:
        console += f"[{port}][ssh] host: 127.0.0.1   login: toolkit-lab   credential: [REDACTED]\n"
    console += (
        f"1 of 1 target completed, {int(accepted)} valid credential found\n"
        "Hydra (SYNTHETIC) finished at 2026-09-28 00:00:00\n"
    )
    structured = {
        "generator": {
            "software": "Hydra",
            "version": "v9.5",
            "built": "SYNTHETIC",
            "server": "127.0.0.1",
            "service": "ssh",
            "jsonoutputversion": "1.00",
            "commandline": (
                "/usr/bin/hydra -l toolkit-lab -P /proc/self/fd/4 -t 1 -f -I -K -4 "
                f"-w 3 -W 1 -s {port} -o /proc/self/fd/7 -b jsonv1 127.0.0.1 ssh"
            ),
        },
        "results": [
            {
                "port": port,
                "service": "ssh",
                "host": "127.0.0.1",
                "login": "toolkit-lab",
                "password": "[REDACTED]",
            }
        ]
        if accepted
        else [],
        "success": True,
        "errormessages": [],
        "quantityfound": int(accepted),
    }
    result = {
        "format": "hydra-lab-envelope-v1",
        "console": console,
        "hydra": json.dumps(structured),
        "audit": [
            {"username": "toolkit-lab", "candidate_index": i, "accepted": accepted and i == count}
            for i in range(1, count + 1)
        ],
        "completion": {
            "tool": "hydra",
            "tool_version": "9.5",
            "tool_exit_code": 0,
            "target": "127.0.0.1",
            "port": port,
            "scenario": scenario,
            "normal_end": True,
            "attempt_limit": 3,
            "attempts": count,
            "successes": int(accepted),
            "secret_redacted": True,
            "secret_values_checked": 3 if accepted else 4,
            "canaries_absent": True,
        },
    }
    return rehash(result)


def rehash(envelope):
    for name in ("console", "hydra"):
        envelope[name + "_sha256"] = hashlib.sha256(envelope[name].encode()).hexdigest()
    return envelope


def parse(envelope, *, version="9.5", source="SYNTHETIC:hydra-unit"):
    return hydra.parse_hydra_envelope(
        json.dumps(envelope).encode(), source_id=source, tool_version=version
    )


@pytest.mark.parametrize("scenario", ["success", "exhausted"])
def test_complete_evidence_tracks_scope_hashes_and_limited_conclusion(scenario):
    envelope = fixture_envelope(scenario)
    result = parse(envelope)
    positive = scenario == "success"
    assert result.conclusion == (Conclusion.DETECTED if positive else Conclusion.NOT_DETECTED)
    assert result.partial is False and result.parse_error is None
    assert len(result.findings) == int(positive)
    assert len(result.observations) == int(not positive)
    item = (result.findings or result.observations)[0]
    assert item.tool_name == "hydra" and item.tool_version == "9.5"
    assert item.target == "127.0.0.1" and "toolkit-lab" in item.location
    assert item.severity == ("Medium" if positive else "Informational")
    assert item.verification_status == "tool_observed"
    assert item.source_id.startswith("SYNTHETIC:hydra-unit#")
    assert item.observed_at.endswith("+00:00")
    assert "limit" in item.severity_basis.lower()
    assert envelope["console_sha256"] in result.explanation
    assert envelope["hydra_sha256"] in item.evidence
    assert (
        f"Verified {envelope['completion']['attempts']} authentication attempts"
        in result.explanation
    )
    assert "no secret value or secret-derived hash" in result.explanation


@pytest.mark.parametrize(("scenario", "accepted"), [("success", False), ("exhausted", True)])
def test_scenario_name_does_not_determine_conclusion(scenario, accepted):
    result = parse(fixture_envelope(scenario, accepted=accepted))
    assert result.conclusion == (Conclusion.DETECTED if accepted else Conclusion.NOT_DETECTED)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tool", "other"),
        ("tool_version", "9.6"),
        ("tool_exit_code", 1),
        ("tool_exit_code", False),
        ("target", "127.0.0.2"),
        ("port", 22),
        ("scenario", "unknown"),
        ("normal_end", False),
        ("attempt_limit", 6),
        ("attempt_limit", True),
        ("attempts", 3),
        ("attempts", True),
        ("successes", 0),
        ("successes", True),
        ("secret_redacted", False),
        ("canaries_absent", False),
        ("secret_values_checked", 0),
    ],
)
def test_invalid_completion_never_claims_success_or_clean_target(field, value):
    envelope = fixture_envelope()
    envelope["completion"][field] = value
    result = parse(envelope)
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial
    assert not result.findings and not result.observations and result.parse_error


@pytest.mark.parametrize(
    "change",
    [
        "wrong_user",
        "repeated_candidate",
        "bool_index",
        "nonbool_accepted",
        "accepted_before_last",
        "extra_secret_field",
        "no_audit",
        "excessive",
        "premature_exhaustion",
    ],
)
def test_invalid_authentication_audit_fails_closed(change):
    envelope = fixture_envelope("exhausted" if change == "premature_exhaustion" else "success")
    if change == "wrong_user":
        envelope["audit"][0]["username"] = "other"
    elif change == "repeated_candidate":
        envelope["audit"][1]["candidate_index"] = 1
    elif change == "bool_index":
        envelope["audit"][0]["candidate_index"] = True
    elif change == "nonbool_accepted":
        envelope["audit"][1]["accepted"] = 1
    elif change == "accepted_before_last":
        envelope["audit"][0]["accepted"] = True
        envelope["audit"][1]["accepted"] = False
    elif change == "extra_secret_field":
        envelope["audit"][0]["candidate"] = "SYNTHETIC_REJECTED_SECRET"
    elif change == "no_audit":
        envelope["audit"] = []
    elif change == "excessive":
        envelope["audit"] *= 2
    else:
        envelope["audit"].pop()
        envelope["completion"]["attempts"] = 2
    result = parse(envelope)
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial
    assert "SYNTHETIC_REJECTED_SECRET" not in result.parse_error


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("generator", "version", "9.5"),
        ("generator", "server", "127.0.0.2"),
        ("generator", "service", "ftp"),
        ("generator", "jsonoutputversion", "2.0"),
        ("generator", "commandline", "/usr/bin/hydra arbitrary"),
        ("result", "password", "SYNTHETIC_REJECTED_SECRET"),
        ("result", "login", "root"),
        ("result", "service", "ftp"),
        ("result", "host", "127.0.0.2"),
        ("result", "port", "18022"),
        ("top", "success", False),
        ("top", "errormessages", ["failure"]),
        ("top", "quantityfound", 0),
        ("top", "quantityfound", True),
        ("top", "results", []),
    ],
)
def test_structured_error_scope_or_unredacted_secret_is_inconclusive(section, field, value):
    envelope = fixture_envelope()
    structured = json.loads(envelope["hydra"])
    selected = (
        structured["results"][0] if section == "result" else structured.get(section, structured)
    )
    selected[field] = value
    envelope["hydra"] = json.dumps(structured)
    result = parse(rehash(envelope))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial
    assert "SYNTHETIC_REJECTED_SECRET" not in result.parse_error


@pytest.mark.parametrize(
    "change",
    [
        "truncated",
        "error",
        "timeout",
        "raw_secret",
        "wrong_summary",
        "missing_credential",
        "duplicate_finish",
        "after_finish",
        "wrong_host",
        "wrong_account",
    ],
)
def test_partial_or_contradictory_console_never_yields_security_conclusion(change):
    envelope = fixture_envelope()
    console = envelope["console"]
    if change == "truncated":
        console = console.split("Hydra (SYNTHETIC)")[0]
    elif change == "error":
        console = "[ERROR] connection failed\n" + console
    elif change == "timeout":
        console = "[ERROR] connection timed out\n" + console
    elif change == "raw_secret":
        console = console.replace("credential: [REDACTED]", "password: SYNTHETIC_REJECTED_SECRET")
    elif change == "wrong_summary":
        console = console.replace("1 valid", "0 valid")
    elif change == "missing_credential":
        console = "\n".join(line for line in console.splitlines() if "credential:" not in line)
    elif change == "duplicate_finish":
        console += "Hydra (SYNTHETIC) finished at duplicate\n"
    elif change == "after_finish":
        console += "unfinished extra output\n"
    elif change == "wrong_host":
        console = console.replace("host: 127.0.0.1", "host: 127.0.0.2")
    else:
        console = console.replace("login: toolkit-lab", "login: other")
    envelope["console"] = console
    result = parse(rehash(envelope))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial


@pytest.mark.parametrize("key", ["console", "hydra"])
def test_changed_source_with_stale_hash_is_rejected(key):
    envelope = fixture_envelope()
    envelope[key] += " "
    assert parse(envelope).conclusion == Conclusion.INCONCLUSIVE


@pytest.mark.parametrize(
    "content",
    [b"", b"{", b"\xff", b"[]", b"x" * 1_048_577],
    ids=["empty", "corrupt", "invalid-utf8", "wrong-type", "oversized"],
)
def test_empty_corrupt_wrong_type_or_oversize_output_is_inconclusive(content):
    result = hydra.parse_hydra_envelope(content, source_id="SYNTHETIC", tool_version="9.5")
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial


def test_duplicate_json_field_and_missing_provenance_rejected():
    envelope = fixture_envelope()
    raw = json.dumps(envelope).replace(
        '"normal_end": true', '"normal_end": false, "normal_end": true'
    )
    result = hydra.parse_hydra_envelope(raw.encode(), source_id="SYNTHETIC", tool_version="9.5")
    assert result.conclusion == Conclusion.INCONCLUSIVE
    assert parse(envelope, version="9.6").conclusion == Conclusion.INCONCLUSIVE
    assert parse(envelope, source=" ").conclusion == Conclusion.INCONCLUSIVE


def test_recorded_adapter_version_mismatch_fails_closed(mocked_probe):
    result = hydra.HydraAdapter().parse(
        json.dumps(fixture_envelope()).encode(), source_id="SYNTHETIC", tool_version="9.6"
    )
    assert result.conclusion == Conclusion.INCONCLUSIVE
