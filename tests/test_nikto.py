"""SYNTHETIC TEST ONLY: authored XML and mocked probes, never real Nikto scans."""

import hashlib
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from toolkit.adapters import nikto
from toolkit.contracts import PROFILES, Conclusion, TargetSpec
from toolkit.runner import RunOutcome

XML = b"""<?xml version="1.0" ?>
<!DOCTYPE niktoscans SYSTEM "/var/lib/nikto/docs/nikto.dtd">
<!-- SYNTHETIC TEST ONLY: manually authored parser fixture. -->
<niktoscans>
 <niktoscan hoststest="1" options="SYNTHETIC TEST ONLY" version="2.5.0"
 scanstart="Mon Sep 28 2026 05:30:00" scanend="Mon Sep 28 2026 05:30:01"
 scanelapsed="1" nxmlversion="1.2">
  <scandetails targetip="127.0.0.1" targethostname="127.0.0.1" targetport="18080"
  targetbanner="SYNTHETIC HTTP" starttime="SYNTHETIC" sitename="http://127.0.0.1:18080/"
  siteip="http://127.0.0.1:18080/" hostheader="127.0.0.1:18080" errors="0" checks="2">
   <item id="SYNTHETIC_HEADER" method="GET">
    <description><![CDATA[The X-Frame-Options header is not present.]]></description>
    <uri><![CDATA[/]]></uri>
    <namelink>http://127.0.0.1:18080/</namelink>
    <iplink>http://127.0.0.1:18080/</iplink>
    <references>https://example.invalid/SYNTHETIC_REFERENCE</references>
   </item>
   <item id="SYNTHETIC_METHODS" method="OPTIONS">
    <description><![CDATA[Allowed HTTP Methods: GET, HEAD.]]></description>
    <uri><![CDATA[/]]></uri><references></references>
   </item>
   <statistics elapsed="1" itemsfound="2" itemstested="2" endtime="SYNTHETIC_END"/>
  </scandetails>
 </niktoscan>
</niktoscans>"""


COMPLETION = {
    "tool": "nikto",
    "tool_exit_code": 1,
    "requests": 10,
    "errors": 0,
    "items": 2,
    "hosts_tested": 1,
}


def parse(xml=XML, version="2.5.0", completion=None):
    return nikto.parse_nikto_xml(
        xml,
        source_id="SYNTHETIC_TEST_ONLY:xml",
        tool_version=version,
        completion=COMPLETION if completion is None else completion,
    )


def test_header_omission_is_potential_and_methods_are_observations():
    result = parse()
    assert result.conclusion == Conclusion.DETECTED
    assert not result.partial and result.parse_error is None
    assert len(result.findings) == len(result.observations) == 1
    finding = result.findings[0]
    assert finding.severity == "Low" and finding.verification_status == "unverified"
    assert "not proof" in finding.severity_basis
    assert "manual validation" in finding.confidence
    assert finding.observed_at.endswith("+00:00")
    assert "SYNTHETIC_TEST_ONLY:xml" in finding.source_id
    assert finding.references == ("https://example.invalid/SYNTHETIC_REFERENCE",)
    assert "X-Frame-Options" in finding.evidence and "Source XML:" in finding.evidence
    assert result.observations[0].severity == "Informational"


def test_complete_zero_items_is_limited_nondetection_not_general_clean_verdict():
    start, end = XML.index(b"<item "), XML.index(b"<statistics ")
    xml = (XML[:start] + XML[end:]).replace(b'itemsfound="2"', b'itemsfound="0"')
    result = parse(xml, completion={**COMPLETION, "items": 0, "tool_exit_code": 0})
    assert result.conclusion == Conclusion.NOT_DETECTED
    assert not result.findings and not result.observations
    assert "does not establish" in result.explanation


@pytest.mark.parametrize(
    "xml",
    [b"", b"text", b"<niktoscans>", b"\xff", b"x" * 1_048_577],
    ids=["empty", "plain_text", "truncated", "non_utf8", "oversized"],
)
def test_invalid_output_never_implies_a_clean_target(xml):
    result = parse(xml)
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial and result.parse_error
    assert not result.findings and not result.observations


@pytest.mark.parametrize(
    "declaration",
    [
        b'<!DOCTYPE niktoscans SYSTEM "file:///etc/passwd">',
        b'<!DOCTYPE niktoscans SYSTEM "https://example.invalid/nikto.dtd">',
        b'<!DOCTYPE niktoscans [<!ENTITY secret SYSTEM "file:///etc/passwd">]>',
        b'<!DOCTYPE niktoscans [<!ENTITY harmless "text">]>',
    ],
)
def test_external_and_internal_dtds_never_reach_xml_parser(declaration, monkeypatch):
    monkeypatch.setattr(nikto.ET, "fromstring", lambda _: pytest.fail("unsafe XML reached parser"))
    result = parse(XML.replace(nikto._DOCTYPE.encode(), declaration))
    assert result.parse_error and result.conclusion == Conclusion.INCONCLUSIVE


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (b'version="2.5.0"', b'version="2.4.0"'),
        (b'nxmlversion="1.2"', b'nxmlversion="9"'),
        (b'hoststest="1"', b'hoststest="2"'),
        (b'targetip="127.0.0.1"', b'targetip="127.0.0.2"'),
        (b'targethostname="127.0.0.1"', b'targethostname="outside.invalid"'),
        (b'targetport="18080"', b'targetport="80"'),
        (b'siteip="http://127.0.0.1:18080/"', b'siteip="http://127.0.0.2:18080/"'),
        (b'sitename="http://127.0.0.1:18080/"', b'sitename="http://127.0.0.1:18080/other"'),
        (b'hostheader="127.0.0.1:18080"', b'hostheader="outside.invalid"'),
        (b"<uri><![CDATA[/]]></uri>", b"<uri><![CDATA[/outside]]></uri>"),
        (b"<iplink>http://127.0.0.1:18080/</iplink>", b"<iplink>http://127.0.0.2:18080/</iplink>"),
        (b'method="GET"', b'method="POST"'),
        (b"https://example.invalid/SYNTHETIC_REFERENCE", b"javascript:alert(1)"),
    ],
)
def test_version_scope_method_and_unsafe_link_mismatch_rejects_evidence(before, after):
    result = parse(XML.replace(before, after))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error
    assert not result.findings and not result.observations


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (b'errors="0"', b'errors="1"'),
        (b'checks="2"', b'checks="0"'),
        (b'itemstested="2"', b'itemstested="0"'),
        (b'itemsfound="2"', b'itemsfound="1"'),
        (b'endtime="SYNTHETIC_END"', b'endtime=""'),
    ],
)
def test_error_or_incomplete_statistics_are_partial_never_nondetection(before, after):
    result = parse(XML.replace(before, after))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial and result.parse_error
    assert len(result.findings) == len(result.observations) == 1


def test_missing_completion_and_corrupt_xml_are_distinct():
    start, end = XML.index(b"<statistics "), XML.index(b"/>", XML.index(b"<statistics ")) + 2
    partial = parse(XML[:start] + XML[end:])
    corrupt = parse(XML[:start])
    assert partial.partial and partial.parse_error and partial.findings
    assert corrupt.partial and corrupt.parse_error and not corrupt.findings


def test_no_guessed_or_unsupported_recorded_version():
    assert parse(version="").parse_error
    assert parse(version="2.6.0").parse_error


@pytest.fixture
def mocked_probe(monkeypatch, tmp_path):
    probes = []
    monkeypatch.setattr(nikto, "_validate_runtime", lambda: None)
    monkeypatch.setattr(nikto, "PERL", tmp_path / "perl")
    monkeypatch.setattr(nikto, "NIKTO_SCRIPT", tmp_path / "nikto.pl")
    monkeypatch.setattr(nikto, "UNSHARE", tmp_path / "unshare")

    def probe(spec, directory):
        probes.append((spec, directory))
        return RunOutcome("completed", 0, "Nikto 2.5.0 (LW 2.5)\n", False, None, 1)

    monkeypatch.setattr(nikto, "run_command", probe)
    return probes


def test_constructor_uses_only_fixed_bounded_version_probe(mocked_probe):
    adapter = nikto.NiktoAdapter()
    assert adapter.version == "2.5.0" and adapter.profile == PROFILES["nikto-web"]
    assert len(mocked_probe) == 1
    spec, directory = mocked_probe[0]
    assert spec.executable == nikto.PERL
    assert spec.arguments == (
        str(nikto.NIKTO_SCRIPT),
        "-config",
        str(nikto.NIKTO_CONFIG),
        "-Version",
    )
    assert spec.timeout_seconds == 5 and spec.max_output_bytes == 8192
    assert not directory.exists()


@pytest.mark.parametrize("failure", ["failed", "partial", "unknown", "unsupported", "cleanup"])
def test_probe_failure_does_not_guess_tool_version(mocked_probe, monkeypatch, failure):
    outcome = RunOutcome("completed", 0, "Nikto 2.5.0 (LW 2.5)\n", False, None, 1)
    changes = {
        "failed": {"state": "failed"},
        "partial": {"partial": True},
        "unknown": {"output": "not a Nikto version"},
        "unsupported": {"output": "Nikto 2.6.0 (LW 2.5)\n"},
        "cleanup": {"cleanup_confirmed": False},
    }
    outcome = replace(outcome, **changes[failure])
    monkeypatch.setattr(nikto, "run_command", lambda *_: outcome)
    with pytest.raises(ValueError, match="version could not be verified"):
        nikto.NiktoAdapter()


def test_build_command_uses_exact_namespace_target_and_structured_file(
    mocked_probe, monkeypatch, tmp_path
):
    paths = []

    def link(path):
        paths.append(path)
        return "net:[4026531840]"

    monkeypatch.setattr(nikto.os, "readlink", link)
    adapter = nikto.NiktoAdapter()
    command = adapter.build_command(nikto.LAB_TARGET, adapter.profile, tmp_path)
    assert command.executable == nikto.UNSHARE
    assert command.arguments == (
        "--user",
        "--map-current-user",
        "--net",
        "--keep-caps",
        str(Path(sys.executable).absolute()),
        str(nikto.LAB_HELPER),
        "--outer-netns",
        "net:[4026531840]",
        "--nikto-scan",
    )
    assert command.structured_output_name == "nikto.json"
    assert command.timeout_seconds == 180
    assert paths == ["/proc/self/ns/net"] and len(mocked_probe) == 1


@pytest.mark.parametrize(
    "target",
    [
        TargetSpec("web", "http://127.0.0.2:18080/", (18080,), "/"),
        TargetSpec("web", "http://127.0.0.1:18080/", (18080, 18081), "/"),
        TargetSpec("web", "https://127.0.0.1:18080/", (18080,), "/"),
        TargetSpec("web", "http://127.0.0.1:18080/path", (18080,), "/path"),
        TargetSpec("web", "http://127.0.0.1:18080/", (18080,), ""),
    ],
)
def test_other_targets_are_rejected_before_command(mocked_probe, tmp_path, target):
    adapter = nikto.NiktoAdapter()
    with pytest.raises(ValueError, match="fixed isolated Nikto"):
        adapter.build_command(target, adapter.profile, tmp_path)


def test_modified_profile_and_invalid_namespace_are_rejected(mocked_probe, monkeypatch, tmp_path):
    adapter = nikto.NiktoAdapter()
    with pytest.raises(ValueError, match="fixed isolated Nikto"):
        adapter.build_command(
            nikto.LAB_TARGET, replace(adapter.profile, timeout_seconds=300), tmp_path
        )
    monkeypatch.setattr(nikto.os, "readlink", lambda _: "net:[1] --unsafe")
    with pytest.raises(ValueError, match="namespace identity is invalid"):
        adapter.build_command(nikto.LAB_TARGET, adapter.profile, tmp_path)


def test_missing_tool_prevents_probe(monkeypatch, tmp_path):
    monkeypatch.setattr(nikto.sys, "platform", "linux")
    monkeypatch.setattr(nikto.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(nikto, "NIKTO", tmp_path / "missing-nikto")
    monkeypatch.setattr(nikto, "run_command", lambda *_: pytest.fail("missing tool was executed"))
    with pytest.raises(ValueError, match="unavailable"):
        nikto.NiktoAdapter()


def envelope(xml=XML, completion=None):
    return {
        "format": "nikto-xml-envelope-v1",
        "xml": xml.decode("utf-8"),
        "xml_sha256": hashlib.sha256(xml).hexdigest(),
        "completion": COMPLETION if completion is None else completion,
    }


def parse_envelope(value):
    return nikto.parse_nikto_envelope(
        json.dumps(value).encode("utf-8"),
        source_id="SYNTHETIC_TEST_ONLY:envelope",
        tool_version="2.5.0",
    )


def test_verified_envelope_preserves_xml_hash_and_real_completion_counts(mocked_probe):
    xml = (
        XML.replace(b'hoststest="1"', b'hoststest="0"')
        .replace(b'scanend="Mon Sep 28 2026 05:30:01"', b'scanend="Thu Jan 1 1970"')
        .replace(b'checks="2"', b'checks="6954"')
        .replace(b'itemstested="2"', b'itemstested="6954"')
    )
    payload = json.dumps(envelope(xml)).encode("utf-8")
    result = nikto.NiktoAdapter().parse(
        payload, source_id="SYNTHETIC_TEST_ONLY:envelope", tool_version="2.5.0"
    )
    assert result.conclusion == Conclusion.DETECTED and result.parse_error is None
    assert hashlib.sha256(xml).hexdigest() in result.explanation
    assert "10 requests, 0 errors and 1 host" in result.explanation
    assert "actual Nikto exit code 1" in result.explanation
    assert "tool database, not actual HTTP request totals" in result.explanation
    assert "1970" not in result.explanation


def test_raw_xml_without_independent_completion_cannot_pass():
    result = nikto.parse_nikto_xml(XML, source_id="SYNTHETIC_TEST_ONLY", tool_version="2.5.0")
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error
    result = nikto.parse_nikto_envelope(XML, source_id="SYNTHETIC_TEST_ONLY", tool_version="2.5.0")
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("tool", "other"),
        ("requests", 0),
        ("requests", True),
        ("errors", 1),
        ("items", 0),
        ("items", 3),
        ("hosts_tested", 0),
        ("hosts_tested", 2),
        ("tool_exit_code", 2),
        ("tool_exit_code", 0),
    ],
)
def test_completion_mismatch_or_error_never_passes(key, value):
    result = parse_envelope(envelope(completion={**COMPLETION, key: value}))
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.partial and result.parse_error


@pytest.mark.parametrize("mode", ["hash", "xml", "format", "completion"])
def test_modified_or_incomplete_envelope_is_rejected(mode):
    data = envelope()
    if mode == "hash":
        data["xml_sha256"] = "0" * 64
    elif mode == "xml":
        data["xml"] += "changed"
    elif mode == "format":
        data["format"] = "unknown"
    else:
        del data["completion"]
    result = parse_envelope(data)
    assert result.conclusion == Conclusion.INCONCLUSIVE and result.parse_error


def test_duplicate_envelope_fields_are_rejected():
    output = b'{"format":"nikto-xml-envelope-v1","format":"nikto-xml-envelope-v1"}'
    result = nikto.parse_nikto_envelope(
        output, source_id="SYNTHETIC_TEST_ONLY", tool_version="2.5.0"
    )
    assert result.parse_error and result.conclusion == Conclusion.INCONCLUSIVE
