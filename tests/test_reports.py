"""Synthetic saved evidence only; no scanner, network service or broker is invoked."""

import hashlib
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import MultiDict

from toolkit.extensions import db
from toolkit.models import (
    Account,
    Assessment,
    Finding,
    Report,
    ReportScan,
    Scan,
    ScanResult,
    Target,
)
from toolkit.reports import create_html_report, create_report


@pytest.fixture
def report_scope(app):
    with app.app_context():
        owner = db.session.scalar(db.select(Account))
        assessment = Assessment(
            created_by_id=owner.id,
            name="SYNTHETIC report assessment",
            description="TEST_ONLY stored evidence",
            scope_description="SYNTHETIC fixtures; no network access.",
        )
        db.session.add(assessment)
        db.session.flush()
        target = Target(
            assessment_id=assessment.id,
            label="SYNTHETIC schema service",
            kind="network",
            address="192.168.56.10",
            ports=[8080, 8081],
        )
        db.session.add(target)
        db.session.flush()
        scans = []
        for tool in ("nmap", "nikto"):
            scan = Scan(
                assessment_id=assessment.id,
                target_id=target.id,
                tool_name=tool,
                tool_version="SYNTHETIC_1.0",
                profile_name=f"synthetic-{tool}",
                status="completed",
                process_state="cleaned",
                target_snapshot={"address": "192.168.56.10", "ports": [8080, 8081]},
                profile_snapshot={"timeout_seconds": 5},
                redacted_log="SYNTHETIC fixture output <script>log()</script>",
            )
            db.session.add(scan)
            db.session.flush()
            observation = {
                "title": "SYNTHETIC open port",
                "location": "tcp/8080",
                "evidence": "SYNTHETIC port state: open",
                "source_id": "fixture:port",
            }
            finding = {
                "title": "SYNTHETIC header observation",
                "location": "/",
                "evidence": '<img src=x onerror="fixture()">',
                "source_id": "TEST_ONLY:web",
                "severity": "Unknown",
                "severity_basis": "Not verified",
                "references": ["javascript:fixture()"],
                "verification_status": "unverified",
            }
            for item in (observation, finding):
                item.update(
                    tool_name=tool,
                    tool_version="SYNTHETIC_1.0",
                    target="192.168.56.10",
                    category="SYNTHETIC classification",
                    observed_at="2026-09-28T01:02:03+00:00",
                    recommendation="Review this SYNTHETIC test evidence.",
                )
            result = ScanResult(
                scan_id=scan.id,
                conclusion="not_tested" if tool == "nmap" else "detected",
                conclusion_basis=f"SYNTHETIC {tool} interpretation only.",
                parser_version="TEST_ONLY_PARSER",
                process_exit_code=0,
                structured_output={
                    "observations": [observation] if tool == "nmap" else [],
                    "findings": [finding] if tool == "nikto" else [],
                    "provenance": {
                        "format": "xml" if tool == "nmap" else "json",
                        "sha256": "a" * 64,
                        "redacted": True,
                        "filename": "/private/NEVER_EXPOSE",
                        "secret": "NEVER_EXPOSE_SECRET",
                    },
                },
            )
            db.session.add(result)
            scans.append(scan)
        db.session.commit()
        return {
            "assessment": assessment.id,
            "target": target.id,
            "scans": [scan.id for scan in scans],
        }


def submit(client, csrf_token, scope, ids=None, *, format=None):
    path = f"/assessments/{scope['assessment']}/reports"
    token = csrf_token(client.get(path))
    data = MultiDict([("csrf_token", token)])
    if format is not None:
        data.add("report_format", format)
    for id in scope["scans"] if ids is None else ids:
        data.add("scan_ids", str(id))
    return client.post(path, data=data)


def report_count(app):
    with app.app_context():
        return db.session.scalar(db.select(db.func.count()).select_from(Report))


def test_multiscan_report_membership_counts_download_and_escaping(
    app, report_scope, authenticated_client, csrf_token
):
    response = submit(authenticated_client, csrf_token, report_scope)
    assert response.status_code == 303
    detail = authenticated_client.get(response.headers["Location"])
    assert detail.status_code == 200 and b"Download HTML" in detail.data
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        assert {link.scan_id for link in report.scan_links} == set(report_scope["scans"])
        assert all(link.assessment_id == report_scope["assessment"] for link in report.scan_links)
        assert report.snapshot["counts"] == {
            "scans": 2,
            "observations": 1,
            "findings": 1,
            "partial": 0,
            "without_result": 0,
            "recorded_evidence": 0,
        }
        assert report.snapshot_version == 2 and report.snapshot["contains_synthetic"] is True
        assert report.snapshot["review"]["counts"] == {
            "findings": 1,
            "observations": 1,
            "occurrences": 2,
        }
        assert {scan["tool_name"] for scan in report.snapshot["scans"]} == {"nmap", "nikto"}
        id, checksum, file_key = report.id, report.content_sha256, report.file_key
    download = authenticated_client.get(f"/reports/{id}/download")
    assert download.status_code == 200 and "attachment" in download.headers["Content-Disposition"]
    assert download.mimetype == "text/html"
    assert hashlib.sha256(download.data).hexdigest() == checksum
    assert b"SYNTHETIC TEST RECORD" in download.data
    assert b"&lt;script&gt;log()&lt;/script&gt;" in download.data
    assert b"&lt;img src=x onerror=&#34;fixture()&#34;&gt;" in download.data
    assert b"<script>" not in download.data and b"<img src=x" not in download.data
    assert b'href="javascript:' not in download.data
    assert b"NEVER_EXPOSE" not in download.data
    assert b"<style>" in download.data and b"default-src 'none'" in download.data
    assert b"<link" not in download.data and b"<script" not in download.data
    assert (Path(app.instance_path) / "reports" / file_key).is_file()
    assert (
        b"Saved reports"
        in authenticated_client.get(f"/assessments/{report_scope['assessment']}/reports").data
    )


@pytest.mark.parametrize(
    "selection",
    [
        [],
        ["0"],
        ["-1"],
        ["word"],
        ["1.5"],
        ["9999999999999999999999"],
        ["999999"],
        ["1", "1"],
        [str(i) for i in range(1, 22)],
    ],
)
def test_invalid_selections_create_neither_report_nor_links(
    app, report_scope, authenticated_client, csrf_token, selection
):
    response = submit(authenticated_client, csrf_token, report_scope, selection)
    assert response.status_code == 400
    assert report_count(app) == 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(ReportScan)) == 0
    assert not (Path(app.instance_path) / "reports").exists()


@pytest.mark.parametrize("state", ["queued", "running"])
def test_in_progress_scan_is_not_offered_and_cannot_be_selected(
    app, report_scope, authenticated_client, csrf_token, state
):
    with app.app_context():
        scan = Scan(
            assessment_id=report_scope["assessment"],
            target_id=report_scope["target"],
            tool_name="SYNTHETIC",
            profile_name="SYNTHETIC",
            status=state,
        )
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id
    page = authenticated_client.get(f"/assessments/{report_scope['assessment']}/reports")
    assert f'id="report-scan-{scan_id}"'.encode() not in page.data
    response = submit(authenticated_client, csrf_token, report_scope, [scan_id])
    assert response.status_code == 400 and report_count(app) == 0


def test_foreign_assessment_scan_rejected_without_partial_report(
    app, report_scope, authenticated_client, csrf_token
):
    with app.app_context():
        owner = db.session.scalar(db.select(Account))
        other = Assessment(
            created_by_id=owner.id, name="SYNTHETIC foreign", scope_description="Test"
        )
        db.session.add(other)
        db.session.flush()
        target = Target(
            assessment_id=other.id,
            label="SYNTHETIC",
            kind="network",
            address="192.168.56.20",
            ports=[8080],
        )
        db.session.add(target)
        db.session.flush()
        scan = Scan(
            assessment_id=other.id,
            target_id=target.id,
            tool_name="SYNTHETIC",
            profile_name="SYNTHETIC",
            status="failed",
        )
        db.session.add(scan)
        db.session.commit()
        foreign_id = scan.id
    response = submit(
        authenticated_client, csrf_token, report_scope, [report_scope["scans"][0], foreign_id]
    )
    assert response.status_code == 400 and report_count(app) == 0


@pytest.mark.parametrize("format", ["html", "pdf"])
def test_report_authentication_csrf_and_unknown_identifiers(
    app, report_scope, authenticated_client, csrf_token, format
):
    created = submit(authenticated_client, csrf_token, report_scope, format=format)
    report_url = created.headers["Location"]
    anonymous = app.test_client()
    for path in (
        f"/assessments/{report_scope['assessment']}/reports",
        report_url,
        report_url + "/download",
    ):
        response = anonymous.get(path)
        assert response.status_code == 302 and response.headers["Location"].endswith("/login")
    path = f"/assessments/{report_scope['assessment']}/reports"
    response = authenticated_client.post(
        path, data={"scan_ids": report_scope["scans"][0], "report_format": format}
    )
    assert response.status_code == 400 and report_count(app) == 1
    token = csrf_token(anonymous.get("/login"))
    response = anonymous.post(
        path,
        data={"csrf_token": token, "scan_ids": report_scope["scans"][0], "report_format": format},
    )
    assert response.status_code == 302 and report_count(app) == 1
    for path in (
        "/reports/999999",
        "/reports/999999/download",
        "/assessments/999999/reports",
        "/reports/999999999999999999999/download",
    ):
        assert authenticated_client.get(path).status_code == 404


@pytest.mark.parametrize("format", ["html", "pdf"])
def test_snapshot_and_artifact_survive_edits_to_original_sources(
    app, report_scope, authenticated_client, csrf_token, format
):
    created = submit(authenticated_client, csrf_token, report_scope, format=format)
    url = created.headers["Location"]
    before = authenticated_client.get(url + "/download").data
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        before_snapshot = json.dumps(report.snapshot, sort_keys=True)
        assessment = db.session.get(Assessment, report_scope["assessment"])
        assessment.name, assessment.scope_description = "CHANGED LATER", "CHANGED SCOPE"
        scan = db.session.get(Scan, report_scope["scans"][0])
        scan.tool_version, scan.redacted_log = "CHANGED VERSION", "CHANGED OUTPUT"
        scan.result.conclusion_basis = "CHANGED BASIS"
        scan.result.structured_output = {"observations": [], "findings": []}
        db.session.commit()
        db.session.expire_all()
        assert (
            json.dumps(db.session.get(Report, report.id).snapshot, sort_keys=True)
            == before_snapshot
        )
    after = authenticated_client.get(url + "/download").data
    assert after == before
    preview = authenticated_client.get(url)
    for changed in (
        b"CHANGED LATER",
        b"CHANGED SCOPE",
        b"CHANGED VERSION",
        b"CHANGED OUTPUT",
        b"CHANGED BASIS",
    ):
        assert changed not in preview.data and changed not in after


@pytest.mark.parametrize("format", ["html", "pdf"])
def test_partial_and_missing_results_keep_explicit_limits(app, report_scope, format):
    with app.app_context():
        first = db.session.get(Scan, report_scope["scans"][0])
        first.status = "timed_out"
        first.result.conclusion, first.result.partial = "inconclusive", True
        first.result.conclusion_basis = "SYNTHETIC timeout; insufficient evidence."
        second = db.session.get(Scan, report_scope["scans"][1])
        second.status = "failed"
        db.session.delete(second.result)
        db.session.commit()
        db.session.expire_all()
        report = create_report(report_scope["assessment"], report_scope["scans"], format)
        assert report.snapshot["counts"]["partial"] == 1
        assert report.snapshot["counts"]["without_result"] == 1
        assert [item["conclusion"] for item in report.snapshot["scans"]] == ["inconclusive", None]
        assert report.snapshot["scans"][1]["conclusion_basis"] == "No interpreted result is stored."
        assert len(report.snapshot["review"]["unavailable_scans"]) == 2


def test_empty_assessment_has_no_report_form(app, authenticated_client):
    with app.app_context():
        owner = db.session.scalar(db.select(Account))
        assessment = Assessment(
            created_by_id=owner.id, name="SYNTHETIC empty", scope_description="Test"
        )
        db.session.add(assessment)
        db.session.commit()
        id = assessment.id
    page = authenticated_client.get(f"/assessments/{id}/reports")
    assert page.status_code == 200 and b"No eligible scans" in page.data
    assert b'name="scan_ids"' not in page.data


def test_evidence_only_synthetic_marker_is_preserved(app, report_scope):
    with app.app_context():
        assessment = db.session.get(Assessment, report_scope["assessment"])
        assessment.name = "Neutral stored assessment"
        scan = db.session.get(Scan, report_scope["scans"][0])
        scan.tool_version, scan.profile_name = "7.95", "nmap-connect"
        scan.result.structured_output = {
            "observations": [
                {
                    "title": "Port observation",
                    "location": "tcp/8080",
                    "source_id": "fixture:source",
                    "evidence": "TEST_ONLY fixture evidence",
                }
            ],
            "findings": [],
        }
        db.session.commit()
        report = create_html_report(assessment.id, [scan.id])
        assert report.snapshot["contains_synthetic"] is True
        assert report.snapshot["scans"][0]["synthetic"] is True


def test_generic_stored_evidence_is_not_miscounted_as_a_vulnerability(app, report_scope):
    with app.app_context():
        scan = db.session.get(Scan, report_scope["scans"][0])
        scan.result.structured_output = {}
        db.session.add(
            Finding(
                result_id=scan.result.id,
                title="SYNTHETIC uncategorized evidence",
                category="unknown",
                location="tcp/8080",
                evidence={"text": "fixture"},
                source_id="SYNTHETIC:unknown",
            )
        )
        db.session.commit()
        report = create_html_report(report_scope["assessment"], [scan.id])
        assert report.snapshot["counts"]["findings"] == 0
        assert report.snapshot["counts"]["observations"] == 0
        assert report.snapshot["counts"]["recorded_evidence"] == 1


def test_failed_scan_cannot_publish_a_conflicting_non_detection(app, report_scope):
    with app.app_context():
        scan = db.session.get(Scan, report_scope["scans"][0])
        scan.status, scan.result.conclusion = "failed", "not_detected"
        db.session.commit()
        with pytest.raises(ValueError, match="cannot establish non-detection"):
            create_html_report(report_scope["assessment"], [scan.id])
        assert db.session.scalar(db.select(db.func.count()).select_from(Report)) == 0


@pytest.mark.parametrize("format", ["html", "pdf"])
def test_write_failure_does_not_commit_report_or_memberships(
    app, report_scope, authenticated_client, csrf_token, monkeypatch, format
):
    def denied(*args, **kwargs):
        raise OSError("PRIVATE_REPORT_STORAGE_PATH")

    monkeypatch.setattr("toolkit.reports._report_directory", denied)
    response = submit(authenticated_client, csrf_token, report_scope, format=format)
    assert response.status_code == 503 and b"PRIVATE_REPORT_STORAGE_PATH" not in response.data
    assert report_count(app) == 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(ReportScan)) == 0


@pytest.mark.parametrize("tamper", ["traversal", "modified", "missing", "hardlink"])
@pytest.mark.parametrize("format", ["html", "pdf"])
def test_download_rejects_unsafe_or_unverified_artifact(
    app, report_scope, authenticated_client, csrf_token, tamper, format
):
    created = submit(authenticated_client, csrf_token, report_scope, format=format)
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        artifact = Path(app.instance_path) / "reports" / report.file_key
        if tamper == "traversal":
            report.file_key = "../config.json"
            db.session.commit()
        elif tamper == "modified":
            artifact.write_text("TAMPERED", encoding="utf-8")
        elif tamper == "missing":
            artifact.unlink()
        else:
            os.link(artifact, artifact.with_suffix(".linked"))
    response = authenticated_client.get(created.headers["Location"] + "/download")
    assert response.status_code == (409 if tamper == "modified" else 404)
    assert b"TAMPERED" not in response.data


def test_oversize_snapshot_fails_without_silent_truncation(app, report_scope, monkeypatch):
    monkeypatch.setattr("toolkit.reports.MAX_SNAPSHOT_BYTES", 100)
    with app.app_context(), pytest.raises(ValueError, match="too large"):
        create_html_report(report_scope["assessment"], report_scope["scans"])
    assert report_count(app) == 0


def test_pdf_multiscan_is_saved_with_correct_type_hash_and_same_snapshot_content(
    app, report_scope, authenticated_client, csrf_token
):
    html = submit(authenticated_client, csrf_token, report_scope)
    pdf = submit(authenticated_client, csrf_token, report_scope, format="pdf")
    assert pdf.status_code == 303
    detail = authenticated_client.get(pdf.headers["Location"])
    assert detail.status_code == 200 and b"Download PDF" in detail.data
    assert b"Recorded totals" in detail.data and b"Grouped evidence totals" in detail.data
    assert b"&lt;img src=x" in detail.data and b"<img src=x" not in detail.data
    download = authenticated_client.get(pdf.headers["Location"] + "/download")
    assert download.status_code == 200 and download.mimetype == "application/pdf"
    assert download.data.startswith(b"%PDF-") and b"%%EOF" in download.data[-128:]
    assert "attachment" in download.headers["Content-Disposition"]
    assert ".pdf" in download.headers["Content-Disposition"]
    with app.app_context():
        records = db.session.scalars(db.select(Report).order_by(Report.id)).all()
        assert [record.format for record in records] == ["html", "pdf"]
        assert records[1].file_key.endswith(".pdf")
        assert records[1].snapshot_version == 2
        assert records[1].content_sha256 == hashlib.sha256(download.data).hexdigest()
        assert {link.scan_id for link in records[1].scan_links} == set(report_scope["scans"])
        snapshots = [deepcopy(record.snapshot) for record in records]
        for snapshot in snapshots:
            del snapshot["created_at"]
        assert snapshots[0] == snapshots[1]
        assert records[0].file_key != records[1].file_key
    assert authenticated_client.get(html.headers["Location"] + "/download").mimetype == "text/html"


@pytest.mark.parametrize("format", ["html", "pdf"])
def test_raw_and_grouped_counts_preserve_repeated_scan_sources(app, report_scope, format):
    with app.app_context():
        source = db.session.get(Scan, report_scope["scans"][1])
        repeated = Scan(
            assessment_id=source.assessment_id,
            target_id=source.target_id,
            tool_name=source.tool_name,
            tool_version=source.tool_version,
            profile_name=source.profile_name,
            status="completed",
            target_snapshot=deepcopy(source.target_snapshot),
        )
        db.session.add(repeated)
        db.session.flush()
        repeated.result = ScanResult(
            conclusion=source.result.conclusion,
            conclusion_basis="SYNTHETIC later occurrence",
            parser_version=source.result.parser_version,
            structured_output=deepcopy(source.result.structured_output),
        )
        db.session.commit()
        report = create_report(report_scope["assessment"], [source.id, repeated.id], format)
        assert report.snapshot["counts"]["findings"] == 2
        assert report.snapshot["review"]["counts"] == {
            "findings": 1,
            "observations": 0,
            "occurrences": 2,
        }
        group = report.snapshot["review"]["groups"][0]
        assert {item["scan_id"] for item in group["sources"]} == {source.id, repeated.id}
        assert all(item["provenance"]["sha256"] == "a" * 64 for item in group["sources"])


@pytest.mark.parametrize("format", ["html", "pdf"])
def test_terminal_scan_with_empty_evidence_stays_limited(
    app, report_scope, authenticated_client, format
):
    with app.app_context():
        scan = db.session.get(Scan, report_scope["scans"][0])
        scan.result.structured_output = {"findings": [], "observations": []}
        scan.result.conclusion = "not_detected"
        scan.result.conclusion_basis = "SYNTHETIC no matches in this limited profile only."
        db.session.commit()
        report = create_report(report_scope["assessment"], [scan.id], format)
        report_id = report.id
        assert report.snapshot["review"]["counts"] == {
            "findings": 0,
            "observations": 0,
            "occurrences": 0,
        }
    preview = authenticated_client.get(f"/reports/{report_id}")
    assert preview.status_code == 200
    assert b"No valid evidence groups" in preview.data
    assert b"SYNTHETIC no matches in this limited profile only" in preview.data
    assert b"This does not establish a secure target" in preview.data


@pytest.mark.parametrize("format", ["PDF", "../pdf", "text/html", "exe", ""])
def test_unlisted_report_format_creates_nothing(
    app, report_scope, authenticated_client, csrf_token, format
):
    response = submit(authenticated_client, csrf_token, report_scope, format=format)
    assert response.status_code == 400 and report_count(app) == 0
    assert not (Path(app.instance_path) / "reports").exists()


def test_duplicate_format_field_is_rejected(app, report_scope, authenticated_client, csrf_token):
    path = f"/assessments/{report_scope['assessment']}/reports"
    data = MultiDict(
        [
            ("csrf_token", csrf_token(authenticated_client.get(path))),
            ("scan_ids", str(report_scope["scans"][0])),
            ("report_format", "html"),
            ("report_format", "pdf"),
        ]
    )
    assert authenticated_client.post(path, data=data).status_code == 400
    assert report_count(app) == 0


def test_pdf_page_limit_returns_actionable_error_without_artifact(
    app, report_scope, authenticated_client, csrf_token, monkeypatch
):
    monkeypatch.setattr("toolkit.pdf_report.MAX_PAGES", 1)
    response = submit(authenticated_client, csrf_token, report_scope, format="pdf")
    assert response.status_code == 400
    assert b"exceeds PDF layout limits. Choose fewer scans." in response.data
    assert report_count(app) == 0
    assert not (Path(app.instance_path) / "reports").exists()


@pytest.mark.parametrize("format", ["html", "pdf"])
@pytest.mark.parametrize("failure", ["render", "fsync", "commit", "oversize", "wrong_type"])
def test_generation_failure_rolls_back_records_and_owned_files(
    app, report_scope, authenticated_client, csrf_token, monkeypatch, format, failure
):
    path = f"/assessments/{report_scope['assessment']}/reports"
    token = csrf_token(authenticated_client.get(path))

    def fail(*args, **kwargs):
        if failure == "commit":
            raise SQLAlchemyError("PRIVATE_FAILURE_DETAIL")
        if failure == "fsync":
            raise OSError("PRIVATE_FAILURE_DETAIL")
        raise RuntimeError("PRIVATE_FAILURE_DETAIL")

    if failure in {"render", "wrong_type"}:
        replacement = fail if failure == "render" else lambda *args, **kwargs: "WRONG_TYPE"
        if format == "pdf":
            monkeypatch.setattr("toolkit.pdf_report.render_pdf", replacement)
        else:
            from toolkit import reports as module

            original = module.render_template

            def render(name, **kwargs):
                return (
                    replacement(name, **kwargs)
                    if name == "report_document.html"
                    else original(name, **kwargs)
                )

            monkeypatch.setattr(module, "render_template", render)
    elif failure == "fsync":
        monkeypatch.setattr("toolkit.reports.os.fsync", fail)
    elif failure == "commit":
        monkeypatch.setattr(db.session, "commit", fail)
    else:
        monkeypatch.setattr("toolkit.reports.MAX_ARTIFACT_BYTES", 16)
    response = authenticated_client.post(
        path,
        data={
            "csrf_token": token,
            "scan_ids": report_scope["scans"],
            "report_format": format,
        },
    )
    assert response.status_code == (400 if failure == "oversize" else 503)
    assert b"PRIVATE_FAILURE_DETAIL" not in response.data and b"WRONG_TYPE" not in response.data
    assert report_count(app) == 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(ReportScan)) == 0
    directory = Path(app.instance_path) / "reports"
    assert not directory.exists() or list(directory.iterdir()) == []


@pytest.mark.parametrize("format", ["html", "pdf"])
@pytest.mark.parametrize("tamper", ["extension", "format", "signature"])
def test_format_and_artifact_cannot_disagree(
    app, report_scope, authenticated_client, csrf_token, format, tamper
):
    created = submit(authenticated_client, csrf_token, report_scope, format=format)
    other = "pdf" if format == "html" else "html"
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        artifact = Path(app.instance_path) / "reports" / report.file_key
        if tamper == "extension":
            report.file_key = artifact.stem + "." + other
        elif tamper == "format":
            report.format = other
        else:
            content = (
                b"%PDF-1.4\nSYNTHETIC bad type"
                if format == "html"
                else b"<!doctype html><p>SYNTHETIC bad type</p>"
            )
            artifact.write_bytes(content)
            report.content_sha256 = hashlib.sha256(content).hexdigest()
        db.session.commit()
    for suffix in ("", "/download"):
        response = authenticated_client.get(created.headers["Location"] + suffix)
        assert response.status_code == (409 if tamper == "signature" else 404)
        assert b"SYNTHETIC bad type" not in response.data


def test_legacy_v1_html_download_remains_exact_and_preview_uses_original_snapshot(
    app, report_scope, authenticated_client, csrf_token, monkeypatch
):
    created = submit(authenticated_client, csrf_token, report_scope)
    legacy_bytes = b"<!doctype html><html><body>SYNTHETIC archived v1 document</body></html>"
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        snapshot = deepcopy(report.snapshot)
        snapshot.pop("review")
        snapshot["version"] = 1
        report.snapshot, report.snapshot_version = snapshot, 1
        report.content_sha256 = hashlib.sha256(legacy_bytes).hexdigest()
        (Path(app.instance_path) / "reports" / report.file_key).write_bytes(legacy_bytes)
        db.session.commit()
    detail = authenticated_client.get(created.headers["Location"])
    assert detail.status_code == 200 and b"Snapshot version 1" in detail.data

    def forbidden(*args, **kwargs):
        pytest.fail("An archived report download must never regenerate its bytes.")

    monkeypatch.setattr("toolkit.reports.render_template", forbidden)
    downloaded = authenticated_client.get(created.headers["Location"] + "/download")
    assert downloaded.status_code == 200 and downloaded.data == legacy_bytes


@pytest.mark.skipif(
    os.name != "posix",
    reason="Actual report symlink and POSIX permission validation requires Linux.",
)
@pytest.mark.parametrize("tamper", ["symlink", "public_mode"])
def test_posix_pdf_storage_guards(app, report_scope, authenticated_client, csrf_token, tamper):
    created = submit(authenticated_client, csrf_token, report_scope, format="pdf")
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        path = Path(app.instance_path) / "reports" / report.file_key
        if tamper == "symlink":
            other = path.with_suffix(".owned-test-copy")
            path.rename(other)
            path.symlink_to(other)
        else:
            path.chmod(0o644)
    assert authenticated_client.get(created.headers["Location"] + "/download").status_code == 404
