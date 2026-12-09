"""Actual in-memory PDF generation using labelled synthetic snapshots only.

No new PDF parser dependency: the checks below inspect PDF structure and decode
ReportLab content streams; acceptance separately extracts text and views pages.
"""

import base64
import re
import urllib.request
import zlib
from copy import deepcopy

import pytest

from toolkit import pdf_report


def snapshot(*, version=2, with_scan=True):
    record = {
        "title": "SYNTHETIC evidence title",
        "tool_name": "nikto",
        "tool_version": "2.5.0",
        "target": "http://127.0.0.1:18080/",
        "location": "GET /",
        "category": "Headers",
        "severity": "Low",
        "severity_basis": "SYNTHETIC unverified configuration observation",
        "confidence": "Tool observed",
        "verification_status": "unverified",
        "recommendation": "Review the evidence within the approved laboratory.",
        "references": ["https://example.invalid/reference"],
        "source_id": "SYNTHETIC:source-1",
        "observed_at": "2026-09-28T00:00:00+00:00",
        "source_identifiers": ["SYNTHETIC:item-1"],
        "evidence": "EVIDENCESTART evidence EVIDENCEEND",
    }
    provenance = {"format": "json", "sha256": "1234567890abcdef" * 4, "redacted": True}
    scan = {
        "id": 11,
        "tool_name": "nikto",
        "tool_version": "2.5.0",
        "profile_name": "nikto-web",
        "status": "completed",
        "synthetic": True,
        "target": {
            "kind": "web",
            "address": "http://127.0.0.1:18080/",
            "ports": [18080],
            "path": "/",
        },
        "profile": {"timeout_seconds": 180},
        "partial": False,
        "conclusion": "detected",
        "conclusion_basis": "SYNTHETIC recorded interpretation.",
        "queued_at": "2026-09-28T00:00:00+00:00",
        "started_at": "2026-09-28T00:00:01+00:00",
        "finished_at": "2026-09-28T00:00:02+00:00",
        "parser_version": "SYNTHETIC-PARSER-1",
        "exit_code": 0,
        "findings": [record],
        "observations": [],
        "recorded_evidence": [],
        "provenance": provenance,
        "redacted_log": "LOGSTART\nSYNTHETIC redacted output\nLOGEND",
    }
    source = {
        "scan_id": 11,
        "source_id": record["source_id"],
        "tool_version": "2.5.0",
        "scan_tool_version": "2.5.0",
        "observed_at": record["observed_at"],
        "execution_status": "completed",
        "conclusion": "detected",
        "partial": False,
        "parse_version": "SYNTHETIC-PARSER-1",
        "source_identifiers": record["source_identifiers"],
        "provenance": provenance,
        "evidence": record["evidence"],
    }
    return {
        "version": version,
        "created_at": "2026-09-28T00:01:00+00:00",
        "assessment": {
            "id": 1,
            "name": "SYNTHETIC PDF assessment",
            "scope": "Fixed isolated lab only.",
            "description": "SYNTHETIC rendering fixture, no scanner execution.",
        },
        "contains_synthetic": True,
        "scans": [scan] if with_scan else [],
        "counts": {
            "scans": int(with_scan),
            "findings": int(with_scan),
            "observations": 0,
            "partial": 0,
            "without_result": 0,
            "recorded_evidence": 0,
        },
        "review": {
            "groups": [
                {
                    **record,
                    "kind": "finding",
                    "id": "b" * 64,
                    "occurrence_count": 1,
                    "sources": [source],
                }
            ]
            if with_scan
            else [],
            "counts": {
                "findings": int(with_scan),
                "observations": 0,
                "occurrences": int(with_scan),
            },
            "unavailable_scans": [],
        },
        "limitations": ["LIMITATIONCANARY - conclusions apply only to the performed test."],
    }


def content_streams(content):
    """Decode passive page streams for assertions, without treating text as instructions."""
    result = []
    for stream in re.findall(rb"stream\r?\n(.*?)endstream", content, re.DOTALL):
        stream = stream.strip()
        if stream.endswith(b"~>"):
            stream = base64.a85decode(stream, adobe=True)
        try:
            stream = zlib.decompress(stream)
        except zlib.error:
            pass
        result.append(stream)
    return b"\n".join(result)


def pages(content):
    return len(re.findall(rb"/Type\s*/Page\b", content))


def literal_text(content):
    # Join ReportLab literal Tj fragments for tokens that wrap between lines.
    fragments = re.findall(rb"\(((?:\\.|[^\\)])*)\)\s*Tj", content_streams(content))
    return b"".join(fragments)


def test_v2_embeds_fonts_metadata_all_source_evidence_and_distinct_count_labels():
    saved = snapshot()
    before = deepcopy(saved)
    content = pdf_report.render_pdf(saved, 42)
    assert content.startswith(b"%PDF-") and content.rstrip().endswith(b"%%EOF")
    assert b"/FontFile2" in content and 1 < pages(content) < 12
    decoded = content_streams(content)
    for marker in (
        b"Raw recorded totals",
        b"Unique finding groups",
        b"Distinct source occurrences",
        b"SYNTHETIC:source-1",
        b"EVIDENCESTART",
        b"EVIDENCEEND",
        b"LOGSTART",
        b"LOGEND",
        b"SYNTHETIC-PARSER-1",
        b"1234567890abcdef" * 4,
        b"LIMITATIONCANARY",
        b"Page 1",
    ):
        assert marker in decoded
    assert saved == before


def test_empty_snapshot_explicitly_states_no_results_and_preserves_limitations():
    content = pdf_report.render_pdf(snapshot(with_scan=False), 1)
    decoded = content_streams(content)
    assert b"No common result groups" in decoded
    assert b"No execution records" in decoded and b"LIMITATIONCANARY" in decoded
    assert 1 <= pages(content) <= 3


def test_legacy_snapshot_keeps_raw_evidence_without_fabricating_group_counts():
    saved = snapshot(version=1)
    saved.pop("review")
    content = pdf_report.render_pdf(saved, 12)
    decoded = content_streams(content)
    assert b"Legacy snapshot version 1" in decoded and b"EVIDENCEEND" in decoded
    assert b"Unique finding groups" not in decoded


def test_markup_urls_and_images_are_literal_and_cannot_load_external_resources(monkeypatch):
    saved = snapshot()
    saved["assessment"]["name"] = (
        '<img src="https://example.invalid/TRAP"/><a href="file:///secret">TITLECANARY</a>'
    )
    saved["scans"][0]["findings"][0]["evidence"] = "<script>EVILCANARY()</script>&<b>literal</b>"
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *_args, **_kwargs: pytest.fail("Network used")
    )
    content = pdf_report.render_pdf(saved, 3)
    decoded = literal_text(content)
    assert b"TITLECANARY" in decoded and b"<script>EVILCANARY" in decoded
    assert b"<b>literal</b>" in decoded
    assert not re.search(rb"/(?:Annots|OpenAction|JavaScript|Launch|EmbeddedFile)\b", content)
    assert b"/Subtype /Image" not in content


def test_unsupported_unicode_bidi_controls_are_visible_codepoint_markers():
    saved = snapshot(with_scan=False)
    saved["assessment"]["scope"] = "UNICODECANARY \U0001f512 \u0645 \u202e \x01 \u2014 ENDUNICODE"
    decoded = content_streams(pdf_report.render_pdf(saved, 4))
    for marker in (b"[U+1F512]", b"[U+0645]", b"[U+202E]", b"[U+0001]", b"[U+2014]", b"ENDUNICODE"):
        assert marker in decoded
    assert b"code-point markers" in decoded


def test_long_multiscan_logs_and_unbroken_evidence_paginate_without_losing_ends():
    saved = snapshot(version=1)
    first = saved["scans"][0]
    first["findings"][0]["evidence"] = "TOKENSTART " + "a" * 9000 + " TOKENEND"
    first["redacted_log"] = "LONGLOGSTART\n" + "SYNTHETIC log evidence line\n" * 350 + "LONGLOGEND"
    second = deepcopy(first)
    second["id"] = 12
    second["redacted_log"] = "SECONDLOGSTART\nSECONDLOGEND"
    saved["scans"].append(second)
    saved["counts"]["scans"] = 2
    content = pdf_report.render_pdf(saved, 5)
    decoded = content_streams(content)
    assert 8 <= pages(content) <= 30
    for marker in (
        b"TOKENSTART",
        b"TOKENEND",
        b"LONGLOGSTART",
        b"LONGLOGEND",
        b"SECONDLOGEND",
        b"LIMITATIONCANARY",
    ):
        assert marker in decoded


def test_partial_failed_and_unavailable_scans_stay_explicit():
    saved = snapshot()
    scan = saved["scans"][0]
    scan.update(
        status="timed_out", partial=True, conclusion="inconclusive", failure_reason="TIMEOUTCANARY"
    )
    saved["review"]["unavailable_scans"] = [{"scan_id": 11, "reasons": ["UNAVAILABLECANARY"]}]
    decoded = content_streams(pdf_report.render_pdf(saved, 6))
    for marker in (
        b"timed_out",
        b"inconclusive",
        b"TIMEOUTCANARY",
        b"UNAVAILABLECANARY",
        b"cannot establish a clean target",
    ):
        assert marker in decoded


def test_provenance_allowlist_does_not_expose_arbitrary_paths():
    saved = snapshot()
    for provenance in (
        saved["scans"][0]["provenance"],
        saved["review"]["groups"][0]["sources"][0]["provenance"],
    ):
        provenance.update(filename="/private/NEVEREXPOSE", token="NEVEREXPOSE")
    assert b"NEVEREXPOSE" not in content_streams(pdf_report.render_pdf(saved, 7))


@pytest.mark.parametrize("report_id", [0, -1, True, "1", 2**63])
def test_invalid_report_identity_rejected(report_id):
    with pytest.raises(ValueError, match="identifier"):
        pdf_report.render_pdf(snapshot(), report_id)


@pytest.mark.parametrize("case", ["version", "scans", "review", "unsupported_value", "nonfinite"])
def test_malformed_snapshot_fails_without_returning_partial_artifact(case):
    saved = snapshot()
    if case == "version":
        saved["version"] = 3
    elif case == "scans":
        saved["scans"] = ["invalid"]
    elif case == "review":
        saved["review"] = None
    elif case == "unsupported_value":
        saved["assessment"]["name"] = {"private": "NEVEREXPOSE"}
    else:
        saved["counts"]["scans"] = float("nan")
    with pytest.raises(ValueError):
        pdf_report.render_pdf(saved, 1)


def test_snapshot_output_and_page_limits_fail_explicitly(monkeypatch):
    saved = snapshot()
    monkeypatch.setattr(pdf_report, "MAX_SNAPSHOT_BYTES", 20)
    with pytest.raises(pdf_report.PDFLimitError, match="snapshot limit"):
        pdf_report.render_pdf(saved, 1)
    monkeypatch.setattr(pdf_report, "MAX_SNAPSHOT_BYTES", 4 * 1024 * 1024)
    monkeypatch.setattr(pdf_report, "MAX_PDF_BYTES", 100)
    with pytest.raises(pdf_report.PDFLimitError, match="output limit"):
        pdf_report.render_pdf(saved, 1)
    monkeypatch.setattr(pdf_report, "MAX_PDF_BYTES", 8 * 1024 * 1024)
    monkeypatch.setattr(pdf_report, "MAX_PAGES", 1)
    with pytest.raises(pdf_report.PDFLimitError, match="pages"):
        pdf_report.render_pdf(saved, 1)


def test_missing_bundled_font_has_controlled_error(monkeypatch):
    pdf_report._fonts.cache_clear()
    with monkeypatch.context() as temporary:
        temporary.setattr(
            pdf_report,
            "TTFont",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("missing")),
        )
        with pytest.raises(ValueError, match="Bundled PDF fonts"):
            pdf_report.render_pdf(snapshot(), 1)
    pdf_report._fonts.cache_clear()
