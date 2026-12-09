"""Protected HTML/PDF reports from immutable, same-assessment snapshots."""

import hashlib
import io
import json
import os
import re
import stat
import uuid
from pathlib import Path

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload

from toolkit.auth import login_required
from toolkit.contracts import TERMINAL_STATES
from toolkit.extensions import db
from toolkit.models import Assessment, Report, ReportScan, Scan, ScanResult, utcnow
from toolkit.results import aggregate_results

reports = Blueprint("reports", __name__)
MAX_SCANS = 20
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
FORMATS = {"html": "text/html", "pdf": "application/pdf"}
EVIDENCE_FIELDS = (
    "title",
    "tool_name",
    "tool_version",
    "target",
    "location",
    "category",
    "evidence",
    "source_id",
    "observed_at",
    "severity",
    "severity_basis",
    "confidence",
    "recommendation",
    "references",
    "verification_status",
    "source_identifiers",
)


class ReportRenderError(RuntimeError):
    """Rendering failed without publishing an incomplete report."""


def _assessment(id):
    if not 1 <= id < 2**63:
        abort(404)
    item = db.session.get(Assessment, id)
    if item is None:
        abort(404)
    return item


def _selection(values):
    if not 1 <= len(values) <= MAX_SCANS:
        raise ValueError(f"Select between 1 and {MAX_SCANS} completed or stopped scans.")
    try:
        if any(isinstance(value, bool) for value in values):
            raise ValueError
        ids = [int(value) for value in values]
        if any(not 1 <= id < 2**63 for id in ids) or len(set(ids)) != len(ids):
            raise ValueError
        return ids
    except (ValueError, TypeError):
        raise ValueError("Select distinct, valid scan identifiers.") from None


def _items(structured, name):
    items = structured.get(name, [])
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError("Stored evidence is invalid; this report cannot be generated.")
    return [{key: item[key] for key in EVIDENCE_FIELDS if key in item} for item in items]


def _scan_snapshot(scan, assessment):
    result = scan.result
    if result and scan.status != "completed" and result.conclusion == "not_detected":
        raise ValueError("A failed or stopped scan cannot establish non-detection.")
    structured = result.structured_output if result else {}
    if not isinstance(structured, dict):
        raise ValueError("Stored evidence is invalid; this report cannot be generated.")
    observations, findings = _items(structured, "observations"), _items(structured, "findings")
    provenance = structured.get("provenance", {})
    if not isinstance(provenance, dict):
        raise ValueError("Stored provenance is invalid; this report cannot be generated.")
    markers = " ".join(
        str(value or "")
        for value in (
            scan.tool_name,
            scan.tool_version,
            scan.profile_name,
            assessment.name,
        )
    ).upper()
    synthetic = (
        scan.tool_name == "runner-self-test"
        or structured.get("synthetic") is True
        or provenance.get("synthetic") is True
        or "SYNTHETIC" in markers
        or "TEST_ONLY" in markers
    )
    recorded_evidence = []
    if result and not observations and not findings:
        recorded_evidence = [
            {
                "title": item.title,
                "category": item.category,
                "location": item.location,
                "evidence": item.evidence.get("text", ""),
                "source_id": item.source_id,
                "severity": item.severity,
                "severity_basis": item.severity_basis,
                "confidence": item.confidence,
                "recommendation": item.recommendation,
                "references": item.references,
                "verification_status": item.verification_status,
            }
            for item in result.findings
        ]
    synthetic = synthetic or any(
        marker in str(item.get(field, "")).upper()
        for item in (*observations, *findings, *recorded_evidence)
        for field in ("source_id", "evidence", "source_identifiers")
        for marker in ("SYNTHETIC", "TEST_ONLY")
    )
    return {
        "id": scan.id,
        "tool_name": scan.tool_name,
        "tool_version": scan.tool_version,
        "profile_name": scan.profile_name,
        "status": scan.status,
        "synthetic": synthetic,
        "target": {
            key: scan.target_snapshot[key]
            for key in ("kind", "address", "ports", "path")
            if key in scan.target_snapshot
        },
        "profile": {
            key: scan.profile_snapshot[key]
            for key in (
                "name",
                "tool",
                "target_kind",
                "timeout_seconds",
                "max_output_bytes",
                "max_ports",
                "max_attempts",
                "concurrency",
            )
            if key in scan.profile_snapshot
        },
        "queued_at": scan.queued_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "failure_reason": scan.failure_reason,
        "conclusion": result.conclusion if result else None,
        "conclusion_basis": result.conclusion_basis
        if result
        else "No interpreted result is stored.",
        "parser_version": result.parser_version if result else None,
        "exit_code": result.process_exit_code if result else None,
        "partial": bool(result.partial) if result else None,
        "observations": observations,
        "findings": findings,
        "recorded_evidence": recorded_evidence,
        "provenance": {
            key: provenance[key]
            for key in ("format", "sha256", "redacted", "synthetic")
            if key in provenance
        },
        "redacted_log": scan.redacted_log,
    }


def _report_directory(*, create=False):
    root = Path(current_app.instance_path) / "reports"
    if create:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or root.resolve() != root.absolute():
        raise OSError("Report directory is not private application storage.")
    if root.exists() and os.name == "posix":
        info = root.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise OSError("Report storage permissions are not private.")
    return root


def create_report(assessment_id, scan_ids, format="html"):
    """Persist one snapshot, membership rows and a private fixed-format artifact."""
    if not isinstance(format, str) or format not in FORMATS:
        raise ValueError("Choose HTML or PDF as the report format.")
    ids = _selection(scan_ids)
    assessment = _assessment(assessment_id)
    scans = db.session.scalars(
        db.select(Scan)
        .where(Scan.id.in_(ids))
        .options(
            selectinload(Scan.result).selectinload(ScanResult.findings),
        )
        .order_by(Scan.queued_at, Scan.id)
    ).all()
    if len(scans) != len(ids) or any(scan.assessment_id != assessment_id for scan in scans):
        raise ValueError("Every selected scan must belong to this assessment.")
    if any(scan.status not in TERMINAL_STATES for scan in scans):
        raise ValueError("Running and queued scans cannot be included in a report.")
    snapshot = {
        "version": 2,
        "created_at": utcnow(),
        "assessment": {
            "id": assessment.id,
            "name": assessment.name,
            "description": assessment.description,
            "scope": assessment.scope_description,
        },
        "scans": [_scan_snapshot(scan, assessment) for scan in scans],
        "review": aggregate_results(scans),
        "limitations": [
            "This report covers only the selected execution records and their fixed scopes.",
            "Execution state is separate from a security conclusion. "
            "Failed or partial execution does not establish a clean target.",
            "Observations are distinct from reported findings. Reported findings are "
            "not automatically confirmed vulnerabilities; no CVSS score is inferred.",
            "Recorded totals count raw saved items. Grouped totals deduplicate matching "
            "evidence only within these selected scans, preserving every source occurrence.",
            "Logs are redacted and bounded; they are not complete raw transcripts. "
            "Missing results remain explicitly unavailable.",
        ],
    }
    snapshot["contains_synthetic"] = any(scan["synthetic"] for scan in snapshot["scans"])
    snapshot["counts"] = {
        "scans": len(scans),
        "observations": sum(len(s["observations"]) for s in snapshot["scans"]),
        "findings": sum(len(s["findings"]) for s in snapshot["scans"]),
        "partial": sum(s["partial"] is True for s in snapshot["scans"]),
        "without_result": sum(s["conclusion"] is None for s in snapshot["scans"]),
        "recorded_evidence": sum(len(s["recorded_evidence"]) for s in snapshot["scans"]),
    }
    encoded = json.dumps(snapshot, ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Selected evidence is too large for one report. Choose fewer scans.")
    # JSON round-trip severs mutable ORM JSON references from the saved snapshot.
    snapshot = json.loads(encoded)
    report = Report(
        assessment_id=assessment_id,
        format=format,
        snapshot_version=2,
        snapshot=snapshot,
        created_at=snapshot["created_at"],
    )
    path = None
    try:
        db.session.add(report)
        db.session.flush()
        for scan in scans:
            db.session.add(
                ReportScan(report_id=report.id, scan_id=scan.id, assessment_id=assessment_id)
            )
        try:
            if format == "pdf":
                from toolkit.pdf_report import render_pdf

                content = render_pdf(snapshot, report.id)
            else:
                content = render_template(
                    "report_document.html", snapshot=snapshot, report_id=report.id
                ).encode("utf-8")
        except Exception as exc:
            if format == "pdf":
                from toolkit.pdf_report import PDFLimitError

                if isinstance(exc, PDFLimitError):
                    raise ValueError(
                        "Selected evidence exceeds PDF layout limits. Choose fewer scans."
                    ) from exc
            raise ReportRenderError("Report rendering could not be completed.") from exc
        if not isinstance(content, bytes) or not _matches_format(content, format):
            raise ReportRenderError("The renderer did not produce the selected report format.")
        if len(content) > MAX_ARTIFACT_BYTES:
            raise ValueError("Rendered report is too large. Choose fewer scans.")
        root = _report_directory(create=True)
        file_key = uuid.uuid4().hex + "." + format
        candidate = root / file_key
        descriptor = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        path = candidate
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        report.file_key, report.content_sha256 = file_key, hashlib.sha256(content).hexdigest()
        db.session.commit()
        return report
    except Exception:
        db.session.rollback()
        if path is not None:
            path.unlink(missing_ok=True)
        raise


def create_html_report(assessment_id, scan_ids):
    """Compatibility entry point for existing HTML callers."""
    return create_report(assessment_id, scan_ids, format="html")


def _matches_format(content, format):
    return (
        content.startswith(b"%PDF-")
        if format == "pdf"
        else content.lower().startswith(b"<!doctype html>")
    )


def _saved_report(id):
    if not 1 <= id < 2**63:
        abort(404)
    report = db.session.get(Report, id)
    if report is None or report.format not in FORMATS:
        abort(404)
    return report


def _artifact_bytes(report):
    if (
        report.format not in FORMATS
        or not report.file_key
        or not re.fullmatch(r"[0-9a-f]{32}\." + report.format, report.file_key)
    ):
        abort(404, description="Stored report file is unavailable.")
    try:
        path = _report_directory() / report.file_key
        if path.is_symlink() or not path.is_file():
            abort(404, description="Stored report file is unavailable.")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                abort(404, description="Stored report file is unavailable.")
            if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                abort(404, description="Stored report file is unavailable.")
            content = handle.read(MAX_ARTIFACT_BYTES + 1)
    except OSError:
        abort(404, description="Stored report file is unavailable.")
    if (
        len(content) > MAX_ARTIFACT_BYTES
        or hashlib.sha256(content).hexdigest() != report.content_sha256
        or not _matches_format(content, report.format)
    ):
        abort(409, description="Stored report integrity check failed.")
    return content


@reports.route("/assessments/<int:id>/reports", methods=["GET", "POST"])
@login_required
def assessment_reports(id):
    assessment = _assessment(id)
    status = 200
    if request.method == "POST":
        try:
            if len(request.form.getlist("report_format")) > 1:
                raise ValueError("Choose one report format.")
            report = create_report(
                id, request.form.getlist("scan_ids"), request.form.get("report_format", "html")
            )
            return redirect(url_for("reports.report_detail", id=report.id), code=303)
        except ValueError as exc:
            flash(str(exc), "error")
            status = 400
        except (OSError, SQLAlchemyError, ReportRenderError):
            db.session.rollback()
            flash("The report could not be generated or stored. No report was created.", "error")
            status = 503
    try:
        page = int(request.args.get("page", "1"))
        if not 1 <= page <= 1_000_000:
            raise ValueError
    except ValueError:
        abort(400, description="Use a valid report-selection page.")
    scans = db.paginate(
        db.select(Scan)
        .where(Scan.assessment_id == id, Scan.status.in_(TERMINAL_STATES))
        .options(selectinload(Scan.result))
        .order_by(Scan.queued_at.desc(), Scan.id.desc()),
        page=page,
        per_page=25,
        max_per_page=25,
        error_out=False,
    )
    saved = db.session.scalars(
        db.select(Report)
        .where(Report.assessment_id == id)
        .order_by(Report.created_at.desc(), Report.id.desc())
    ).all()
    return render_template(
        "reports.html", assessment=assessment, scans=scans, saved_reports=saved, max_scans=MAX_SCANS
    ), status


@reports.get("/reports/<int:id>")
@login_required
def report_detail(id):
    report = _saved_report(id)
    _artifact_bytes(report)
    return render_template(
        "report_detail.html", report=report, report_id=report.id, snapshot=report.snapshot
    )


@reports.get("/reports/<int:id>/download")
@login_required
def download_report(id):
    report = _saved_report(id)
    return send_file(
        io.BytesIO(_artifact_bytes(report)),
        mimetype=FORMATS[report.format],
        as_attachment=True,
        download_name=f"assessment-{report.assessment_id}-report-{id}.{report.format}",
        max_age=0,
    )
