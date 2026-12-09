"""Synthetic XML and mocked version probes only; these tests never run Nmap."""

import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from toolkit.adapters import nmap
from toolkit.contracts import PROFILES, Conclusion, TargetSpec
from toolkit.runner import RunOutcome

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_lab_inventory.xml"


@pytest.fixture
def xml():
    return FIXTURE.read_bytes()


def parse(output, version="7.94SVN"):
    return nmap.parse_nmap_xml(
        output, source_id="SYNTHETIC_TEST_ONLY:fixture", tool_version=version
    )


def test_inventory_is_informational_and_has_traceable_port_evidence(xml):
    result = parse(xml)
    assert result.conclusion == Conclusion.NOT_TESTED
    assert not result.findings and not result.partial and result.parse_error is None
    assert len(result.observations) == 2
    opened, closed = result.observations
    assert "18080: open" in opened.title
    assert "SYNTHETIC TEST HTTP" in opened.evidence and "0.TEST" in opened.evidence
    assert "18081: closed" in closed.title and "extraports" in closed.evidence
    for observation in result.observations:
        assert observation.severity == "Informational"
        assert observation.target == "127.0.0.1"
        assert observation.tool_version == "7.94SVN"
        assert observation.source_id.startswith("SYNTHETIC_TEST_ONLY:fixture#host=")
        assert observation.observed_at.endswith("+00:00")
        assert "not vulnerabilities" in observation.severity_basis


def test_explicit_closed_ports_are_not_a_clean_security_verdict(xml):
    xml = xml.replace(
        b'<extraports state="closed" count="1"><extrareasons reason="conn-refused" '
        b'count="1" proto="tcp" ports="18081"/></extraports>',
        b'<port protocol="tcp" portid="18081"><state state="closed"/></port>',
    ).replace(b'state="open"', b'state="closed"')
    result = parse(xml)
    assert result.conclusion == Conclusion.NOT_TESTED
    assert len(result.observations) == 2 and not result.findings


@pytest.mark.parametrize(
    "output",
    [b"", b" ", b"<nmaprun>", b"not XML", b"\xff", b"x" * 1_048_577],
    ids=["empty", "whitespace", "truncated", "plain_text", "non_utf8", "over_limit"],
)
def test_empty_corrupt_non_utf8_and_oversized_output_is_inconclusive(output):
    result = parse(output)
    assert result.conclusion == Conclusion.INCONCLUSIVE
    assert result.partial and result.parse_error and not result.observations


@pytest.mark.parametrize(
    "declaration",
    [
        b'<!DOCTYPE nmaprun SYSTEM "file:///etc/passwd">',
        b'<!DOCTYPE nmaprun PUBLIC "test" "https://example.invalid/nmap.dtd">',
        b'<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
        b'<!DOCTYPE nmaprun [<!ENTITY a "expanded">]>',
        b"<!DOCTYPE nmaprun><!DOCTYPE nmaprun>",
    ],
)
def test_dtds_and_entities_are_rejected_before_xml_parsing(xml, declaration, monkeypatch):
    monkeypatch.setattr(nmap.ET, "fromstring", lambda _: pytest.fail("unsafe XML reached parser"))
    result = parse(xml.replace(b"<!DOCTYPE nmaprun>", declaration))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error
    assert not result.observations


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (b'scanner="nmap"', b'scanner="other"'),
        (b'version="7.94SVN"', b'version="7.95"'),
        (b'addr="127.0.0.1"', b'addr="127.0.0.2"'),
        (b'addrtype="ipv4"', b'addrtype="ipv6"'),
        (b'type="connect"', b'type="syn"'),
        (b'protocol="tcp"', b'protocol="udp"'),
        (b'services="18080-18081"', b'services="1-65535"'),
        (b'portid="18080"', b'portid="22"'),
        (b'ports="18081"', b'ports="18080"'),
        (b'<status state="up"', b'<status state="down"'),
        (b'<state state="open"', b'<state state="unknown"'),
        (b'<extraports state="closed" count="1"', b'<extraports state="closed" count="2"'),
        (b'<address addr="127.0.0.1" addrtype="ipv4"/>', b""),
    ],
)
def test_untrusted_identity_scope_and_inventory_mismatches_drop_observations(xml, before, after):
    result = parse(xml.replace(before, after))
    assert result.conclusion == Conclusion.INCONCLUSIVE
    assert result.partial and result.parse_error and not result.observations


@pytest.mark.parametrize("change", ["missing_stats", "error_exit", "host_counts"])
def test_safe_complete_ports_can_be_retained_as_partial_observations(xml, change):
    if change == "missing_stats":
        xml = xml[: xml.index(b"<runstats>")] + b"</nmaprun>"
    elif change == "error_exit":
        xml = xml.replace(b'exit="success"', b'exit="error"')
    else:
        xml = xml.replace(b'up="1" down="0" total="1"', b'up="0" down="1" total="1"')
    result = parse(xml)
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial and result.parse_error
    assert len(result.observations) == 2 and not result.findings


def test_truncated_output_does_not_salvage_unvalidated_xml(xml):
    result = parse(xml[: xml.index(b"<runstats>")])
    assert result.conclusion == Conclusion.INCONCLUSIVE and not result.observations


def test_duplicate_host_or_port_is_rejected(xml):
    host = xml[xml.index(b"<host ") : xml.index(b"</host>") + len(b"</host>")]
    duplicate_host = parse(xml.replace(b"</nmaprun>", host + b"</nmaprun>"))
    duplicate_port = parse(
        xml.replace(
            b"</ports>", b'<port protocol="tcp" portid="18080"><state state="open"/></port></ports>'
        )
    )
    assert duplicate_host.parse_error and not duplicate_host.observations
    assert duplicate_port.parse_error and not duplicate_port.observations


def test_observed_version_must_be_present_and_match_xml(xml):
    assert parse(xml, "").parse_error
    assert parse(xml, "not a version").parse_error
    assert parse(xml, "7.95").parse_error


@pytest.fixture
def mocked_probe(monkeypatch, tmp_path):
    probes = []
    monkeypatch.setattr(nmap, "_validate_runtime", lambda: None)
    monkeypatch.setattr(nmap, "NMAP", tmp_path / "nmap")
    monkeypatch.setattr(nmap, "UNSHARE", tmp_path / "unshare")

    def probe(spec, directory):
        probes.append((spec, directory))
        return RunOutcome(
            "completed", 0, "Nmap version 7.94SVN ( https://nmap.org )\n", False, None, 1
        )

    monkeypatch.setattr(nmap, "run_command", probe)
    return probes


def test_constructor_only_runs_a_bounded_version_probe(mocked_probe):
    adapter = nmap.NmapAdapter()
    assert adapter.version == "7.94SVN" and adapter.profile == PROFILES["nmap-connect"]
    assert len(mocked_probe) == 1
    spec, directory = mocked_probe[0]
    assert spec.executable == nmap.NMAP and spec.arguments == ("--version",)
    assert spec.timeout_seconds == 5 and spec.max_output_bytes == 8192
    assert not directory.exists()


@pytest.mark.parametrize("failure", ["failed", "partial", "unknown", "cleanup"])
def test_no_guessed_version_on_probe_failure(mocked_probe, monkeypatch, failure):
    outcome = RunOutcome("completed", 0, "Nmap version 7.94SVN\n", False, None, 1)
    if failure == "failed":
        outcome = replace(outcome, state="failed")
    elif failure == "partial":
        outcome = replace(outcome, partial=True)
    elif failure == "unknown":
        outcome = replace(outcome, output="unrecognized version output")
    else:
        outcome = replace(outcome, cleanup_confirmed=False)
    monkeypatch.setattr(nmap, "run_command", lambda *_: outcome)
    with pytest.raises(ValueError, match="version could not be verified"):
        nmap.NmapAdapter()


def test_build_command_delegates_only_to_the_fixed_namespace_helper(
    mocked_probe, tmp_path, monkeypatch
):
    paths = []

    def readlink(path):
        paths.append(path)
        return "net:[4026531992]"

    monkeypatch.setattr(nmap.os, "readlink", readlink)
    adapter = nmap.NmapAdapter()
    command = adapter.build_command(nmap.LAB_TARGET, adapter.profile, tmp_path)
    assert command.executable == nmap.UNSHARE
    assert command.arguments == (
        "--user",
        "--map-current-user",
        "--net",
        "--keep-caps",
        str(Path(sys.executable).absolute()),
        str(nmap.LAB_HELPER),
        "--outer-netns",
        "net:[4026531992]",
        "--scan",
    )
    assert command.structured_output_name == "nmap.xml"
    assert command.timeout_seconds == adapter.profile.timeout_seconds
    assert command.max_output_bytes == adapter.profile.max_output_bytes
    assert len(mocked_probe) == 1  # Command construction never executes the helper.
    assert paths == ["/proc/self/ns/net"]


@pytest.mark.parametrize("identity", ["", "net:[abc]", "net:[12] --scan", "mnt:[12]"])
def test_namespace_identity_must_come_from_a_valid_kernel_link(
    mocked_probe, tmp_path, monkeypatch, identity
):
    monkeypatch.setattr(nmap.os, "readlink", lambda _: identity)
    adapter = nmap.NmapAdapter()
    with pytest.raises(ValueError, match="namespace identity is invalid"):
        adapter.build_command(nmap.LAB_TARGET, adapter.profile, tmp_path)


def test_unreadable_outer_namespace_prevents_command(mocked_probe, tmp_path, monkeypatch):
    def inaccessible(_):
        raise PermissionError("SYNTHETIC TEST ONLY")

    monkeypatch.setattr(nmap.os, "readlink", inaccessible)
    adapter = nmap.NmapAdapter()
    with pytest.raises(ValueError, match="namespace could not be verified"):
        adapter.build_command(nmap.LAB_TARGET, adapter.profile, tmp_path)


@pytest.mark.parametrize(
    "target",
    [
        TargetSpec("network", "127.0.0.2", (18080, 18081)),
        TargetSpec("network", "127.0.0.1", (18080,)),
        TargetSpec("network", "127.0.0.1", (18080, 18081, 22)),
        TargetSpec("network", "127.0.0.1", (18081, 18080)),
        TargetSpec("network", "127.0.0.1", (18080, 18081), "/"),
        TargetSpec("ssh", "127.0.0.1", (18080, 18081)),
    ],
)
def test_command_rejects_every_other_scope(mocked_probe, tmp_path, target):
    adapter = nmap.NmapAdapter()
    with pytest.raises(ValueError, match="fixed isolated"):
        adapter.build_command(target, adapter.profile, tmp_path)


def test_modified_profile_and_relative_workdir_are_rejected(mocked_probe, tmp_path):
    adapter = nmap.NmapAdapter()
    with pytest.raises(ValueError, match="fixed isolated"):
        adapter.build_command(
            nmap.LAB_TARGET, replace(adapter.profile, timeout_seconds=1), tmp_path
        )
    with pytest.raises(ValueError, match="absolute private"):
        adapter.build_command(nmap.LAB_TARGET, adapter.profile, Path("relative"))


def test_adapter_rejects_job_version_different_from_loaded_tool(mocked_probe, xml):
    result = nmap.NmapAdapter().parse(xml, source_id="SYNTHETIC_TEST_ONLY", tool_version="7.95")
    assert result.parse_error and result.conclusion == Conclusion.INCONCLUSIVE


def test_missing_tool_fails_before_probe(monkeypatch, tmp_path):
    monkeypatch.setattr(nmap.sys, "platform", "linux")
    monkeypatch.setattr(nmap.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(nmap, "NMAP", tmp_path / "missing-nmap")
    monkeypatch.setattr(nmap, "run_command", lambda *_: pytest.fail("missing tool was executed"))
    with pytest.raises(ValueError, match="unavailable"):
        nmap.NmapAdapter()


@pytest.mark.parametrize(("platform", "uid"), [("win32", 1000), ("linux", 0)])
def test_runtime_requires_linux_nonroot(monkeypatch, platform, uid):
    monkeypatch.setattr(nmap.sys, "platform", platform)
    monkeypatch.setattr(nmap.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.setattr(nmap, "run_command", lambda *_: pytest.fail("unsupported runtime executed"))
    with pytest.raises(ValueError, match="ordinary Linux user"):
        nmap.NmapAdapter()


@pytest.mark.parametrize(
    ("owner", "mode", "writable"),
    [(1000, 0o100755, False), (0, 0o100775, False), (0, 0o100755, True)],
)
def test_system_executable_must_be_root_owned_and_not_user_writable(
    monkeypatch, owner, mode, writable
):
    path = SimpleNamespace(
        is_file=lambda: True,
        stat=lambda: SimpleNamespace(st_uid=owner, st_mode=mode),
    )
    monkeypatch.setattr(
        nmap.os, "access", lambda _, flag: writable if flag == nmap.os.W_OK else True
    )
    with pytest.raises(ValueError, match="root-owned and not user-writable"):
        nmap._require_executable(path, system=True)


def test_single_aggregate_bucket_accounts_for_both_ports(xml):
    start, end = xml.index(b"<ports>"), xml.index(b"</ports>") + len(b"</ports>")
    xml = xml[:start] + b'<ports><extraports state="closed" count="2"/></ports>' + xml[end:]
    result = parse(xml)
    assert result.conclusion == Conclusion.NOT_TESTED
    assert len(result.observations) == 2
    assert all("closed" in observation.evidence for observation in result.observations)
