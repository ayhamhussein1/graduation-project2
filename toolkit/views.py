"""Protected assessment, fixed-profile admission and persisted execution views."""

import uuid

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from toolkit.auth import login_required
from toolkit.contracts import Conclusion, JobState, accepts_profile_target
from toolkit.diagnostics import diagnose
from toolkit.extensions import db
from toolkit.models import Assessment, Scan, ScanResult, Target
from toolkit.results import TOOLS
from toolkit.scope import authorize_target, normalize_target

web = Blueprint("web", __name__)
BUILTIN_LABS = {
    "nmap-loopback-v1",
    "nmap-nikto-loopback-v1",
    "web-sql-loopback-v1",
    "four-tool-loopback-v1",
}
HISTORY_TOOLS = (*TOOLS, "runner-self-test")


def _record(model, id):
    """Reject identifiers outside SQLite's range before issuing a lookup."""
    if not 1 <= id < 2**63:
        abort(404)
    item = db.session.get(model, id)
    if item is None:
        abort(404)
    return item


def text_field(name, label, *, minimum=0, maximum=1000):
    value = request.form.get(name, "").strip()
    if not minimum <= len(value) <= maximum or any(ord(c) < 32 and c not in "\n\t" for c in value):
        raise ValueError(f"{label} must contain {minimum} to {maximum} characters.")
    return value


@web.get("/")
@login_required
def dashboard():
    counts = {
        name: db.session.scalar(db.select(db.func.count()).select_from(model))
        for name, model in (("assessments", Assessment), ("targets", Target), ("scans", Scan))
    }
    recent = db.session.scalars(db.select(Assessment).order_by(Assessment.id.desc()).limit(5)).all()
    return render_template(
        "dashboard.html",
        counts=counts,
        recent_assessments=recent,
        enabled_profiles=sorted(current_app.config.get("TOOL_ADAPTERS", {})),
        adapter_errors=current_app.config.get("ADAPTER_ERRORS", {}),
    )


@web.route("/assessments", methods=["GET", "POST"])
@login_required
def assessments():
    status = 200
    if request.method == "POST":
        try:
            item = Assessment(
                name=text_field("name", "Name", minimum=1, maximum=120),
                description=text_field("description", "Description", maximum=2000),
                scope_description=text_field("scope_description", "Scope", minimum=1, maximum=2000),
                created_by_id=session["account_id"],
            )
            db.session.add(item)
            db.session.commit()
            return redirect(url_for("web.assessment", id=item.id))
        except ValueError as exc:
            flash(str(exc), "error")
            status = 400
    items = db.session.scalars(db.select(Assessment).order_by(Assessment.id.desc())).all()
    return render_template("assessments.html", assessments=items), status


@web.get("/assessments/<int:id>")
@login_required
def assessment(id):
    item = _record(Assessment, id)
    targets = db.session.scalars(db.select(Target).where(Target.assessment_id == id)).all()
    adapters = current_app.config.get("TOOL_ADAPTERS", {})
    for target in targets:
        target.scan_profiles = []
        target.request_key = str(uuid.uuid4())
        try:
            spec = normalize_target(target.kind, target.address, ",".join(map(str, target.ports)))
            authorize_target(spec, current_app.config["ALLOWED_TARGETS"])
            target.approved = True
            target.scan_profiles = [
                adapter.profile
                for name, adapter in sorted(adapters.items())
                if name == adapter.profile.name and accepts_profile_target(adapter, spec)
            ]
        except ValueError:
            target.approved = False
    scans = db.session.scalars(
        db.select(Scan)
        .where(Scan.assessment_id == id)
        .options(selectinload(Scan.result))
        .order_by(Scan.queued_at.desc(), Scan.id.desc())
        .limit(10)
    ).all()
    return render_template(
        "assessment.html",
        assessment=item,
        targets=targets,
        scans=scans,
        profiles_enabled=bool(adapters),
        builtin_lab=current_app.config.get("BUILTIN_LAB") in BUILTIN_LABS,
    )


@web.post("/assessments/<int:id>/targets")
@login_required
def add_target(id):
    _record(Assessment, id)
    try:
        label = text_field("label", "Label", minimum=1, maximum=120)
        spec = normalize_target(
            request.form.get("kind", ""),
            request.form.get("address", ""),
            request.form.get("ports", ""),
        )
        authorize_target(spec, current_app.config["ALLOWED_TARGETS"])
        existing = db.session.scalars(db.select(Target).where(Target.assessment_id == id)).all()
        if any(
            t.kind == spec.kind and t.address == spec.address and t.ports == list(spec.ports)
            for t in existing
        ):
            raise ValueError("This target is already recorded in this assessment.")
        db.session.add(
            Target(
                assessment_id=id,
                label=label,
                kind=spec.kind,
                address=spec.address,
                ports=list(spec.ports),
                path=spec.path,
            )
        )
        db.session.commit()
        flash("Approved lab target saved. No scan was started.", "success")
    except (ValueError, IntegrityError) as exc:
        db.session.rollback()
        message = str(exc) if isinstance(exc, ValueError) else "Target already exists."
        flash(message, "error")
        return assessment(id), 400
    return redirect(url_for("web.assessment", id=id))


@web.get("/environment")
@login_required
def environment():
    return render_template(
        "environment.html",
        diagnostics=diagnose(),
        allowed_count=len(current_app.config["ALLOWED_TARGETS"]),
        enabled_profiles=sorted(current_app.config.get("TOOL_ADAPTERS", {})),
        adapter_errors=current_app.config.get("ADAPTER_ERRORS", {}),
        builtin_lab=current_app.config.get("BUILTIN_LAB") in BUILTIN_LABS,
    )


@web.post("/assessments/<int:id>/scans")
@login_required
def submit_scan(id):
    from toolkit.jobs import BusyError, QueueUnavailable, enqueue_scan

    _record(Assessment, id)
    try:
        target_id = int(request.form.get("target_id", ""))
        if not 1 <= target_id < 2**63:
            raise ValueError("Select a valid target from this assessment.")
        item = enqueue_scan(
            id, target_id, request.form.get("profile_name", ""), request.form.get("request_key", "")
        )
        if request.form.get("response_mode") == "html":
            return redirect(url_for("web.scan_detail", id=item.id), code=303)
        return jsonify(
            id=item.id, status=item.status, url=url_for("web.scan_detail", id=item.id)
        ), 202
    except QueueUnavailable as exc:
        message, status = str(exc), 503
    except BusyError as exc:
        message, status = str(exc), 409
    except ValueError as exc:
        message, status = str(exc), 400
    if request.form.get("response_mode") == "html":
        flash(message, "error")
        return assessment(id), status
    return jsonify(error=message), status


@web.get("/history")
@login_required
def history():
    limits = {"page": 7, "assessment_id": 19, "tool": 40, "status": 20, "conclusion": 20, "q": 160}
    if set(request.args) - set(limits) or any(
        len(request.args.getlist(key)) != 1 for key in request.args
    ):
        abort(400, description="Use one value for each supported history filter.")
    values = {key: request.args.get(key, "") for key in limits}
    if any(
        len(value) > limits[key]
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for key, value in values.items()
    ):
        abort(400, description="History filters are too long or contain control characters.")
    statuses = tuple(state.value for state in JobState)
    conclusions = tuple(conclusion.value for conclusion in Conclusion)
    if (
        values["tool"] not in ("", *HISTORY_TOOLS)
        or values["status"] not in ("", *statuses)
        or values["conclusion"] not in ("", "missing", *conclusions)
    ):
        abort(400, description="Choose a listed tool, execution status or security conclusion.")
    try:
        for key in ("page", "assessment_id"):
            if key in request.args and not (values[key].isascii() and values[key].isdecimal()):
                raise ValueError
        page = int(values["page"] or "1")
        assessment_id = int(values["assessment_id"]) if "assessment_id" in request.args else None
        if not 1 <= page <= 1_000_000 or (
            assessment_id is not None and not 1 <= assessment_id < 2**63
        ):
            raise ValueError
    except ValueError:
        abort(400, description="Use a valid positive page or assessment identifier.")
    selected_assessment = None
    query = (
        db.select(Scan)
        .join(Scan.assessment)
        .outerjoin(Scan.result)
        .options(selectinload(Scan.assessment), selectinload(Scan.result))
    )
    scope_count = db.select(db.func.count()).select_from(Scan)
    if assessment_id is not None:
        selected_assessment = _record(Assessment, assessment_id)
        query = query.where(Scan.assessment_id == assessment_id)
        scope_count = scope_count.where(Scan.assessment_id == assessment_id)
    filters = {key: values[key].strip() for key in ("tool", "status", "conclusion", "q")}
    if filters["tool"]:
        query = query.where(Scan.tool_name == filters["tool"])
    if filters["status"]:
        query = query.where(Scan.status == filters["status"])
    if filters["conclusion"] == "missing":
        query = query.where(ScanResult.id.is_(None))
    elif filters["conclusion"]:
        query = query.where(ScanResult.conclusion == filters["conclusion"])
    if filters["q"]:
        query = query.where(
            or_(
                *(
                    column.icontains(filters["q"], autoescape=True)
                    for column in (
                        Assessment.name,
                        Scan.tool_name,
                        Scan.tool_version,
                        Scan.profile_name,
                        Scan.target_snapshot["address"].as_string(),
                        Scan.target_snapshot["path"].as_string(),
                    )
                )
            )
        )
    pagination = db.paginate(
        query.order_by(Scan.queued_at.desc(), Scan.id.desc()),
        page=page,
        per_page=25,
        max_per_page=25,
        error_out=False,
    )
    active_filters = {key: value for key, value in filters.items() if value}
    links = {
        key: url_for("web.history", assessment_id=assessment_id, page=number, **active_filters)
        for key, number in (
            ("first", 1),
            ("previous", pagination.prev_num),
            ("next", pagination.next_num),
        )
    }
    return render_template(
        "history.html",
        pagination=pagination,
        selected_assessment=selected_assessment,
        scope_total=db.session.scalar(scope_count),
        filters=filters,
        filters_active=bool(active_filters),
        tools=HISTORY_TOOLS,
        statuses=statuses,
        conclusions=conclusions,
        links=links,
    )


@web.get("/assessments/<int:id>/results")
@login_required
def assessment_results(id):
    from toolkit.results import KINDS, SEVERITIES, TOOLS, aggregate_results, filter_results

    assessment = _record(Assessment, id)
    allowed = {"tool", "severity", "kind", "q", "page"}
    if set(request.args) - allowed or any(
        len(request.args.getlist(key)) != 1 for key in request.args
    ):
        abort(400, description="Use one value for each supported results filter.")
    limits = {"tool": 40, "severity": 32, "kind": 16, "q": 160, "page": 7}
    values = {key: request.args.get(key, "") for key in allowed}
    if any(
        len(value) > limits[key]
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for key, value in values.items()
    ):
        abort(400, description="Results filters are too long or contain control characters.")
    if (
        values["tool"] not in ("", *TOOLS)
        or values["severity"] not in ("", *SEVERITIES)
        or values["kind"] not in ("", *KINDS)
    ):
        abort(400, description="Choose a listed tool, severity or evidence type.")
    try:
        page = int(values["page"] or "1")
        if not 1 <= page <= 1_000_000:
            raise ValueError
    except ValueError:
        abort(400, description="Choose a valid positive results page.")
    scans = db.paginate(
        db.select(Scan)
        .where(Scan.assessment_id == id)
        .options(selectinload(Scan.result))
        .order_by(Scan.queued_at, Scan.id),
        page=page,
        per_page=50,
        max_per_page=50,
        error_out=False,
    )
    if page > max(1, scans.pages):
        abort(404, description="This assessment does not have that results page.")
    filters = {key: values[key].strip() for key in ("tool", "severity", "kind", "q")}
    try:
        review = aggregate_results(scans.items)
        groups = filter_results(
            review["groups"],
            tool=filters["tool"],
            severity=filters["severity"],
            kind=filters["kind"],
            query=filters["q"],
        )
    except ValueError:
        abort(400, description="Stored evidence exceeds the supported results review limits.")
    links = {
        "previous": url_for("web.assessment_results", id=id, page=scans.prev_num, **filters)
        if scans.has_prev
        else None,
        "next": url_for("web.assessment_results", id=id, page=scans.next_num, **filters)
        if scans.has_next
        else None,
    }
    return render_template(
        "results.html",
        assessment=assessment,
        scans=scans,
        review=review,
        groups=groups,
        filters=filters,
        tools=TOOLS,
        severities=SEVERITIES,
        links=links,
    )


@web.get("/scans/<int:id>")
@login_required
def scan_detail(id):
    scan = _record(Scan, id)
    structured = scan.result.structured_output if scan.result else {}
    observations, findings = structured.get("observations", []), structured.get("findings", [])
    return render_template(
        "scan.html",
        scan=scan,
        target=scan.target,
        partial=bool(scan.result and scan.result.partial),
        observations=observations,
        findings=findings,
        stored_evidence=scan.result.findings
        if scan.result and not observations and not findings
        else [],
        provenance=structured.get("provenance", {}),
    )


@web.get("/scans/<int:id>/events")
@login_required
def scan_events(id):
    scan = _record(Scan, id)
    try:
        if set(request.args) - {"after"} or len(request.args.getlist("after")) > 1:
            raise ValueError
        value = request.args.get("after", "-1")
        if len(value) > 19 or not (value == "-1" or (value.isascii() and value.isdecimal())):
            raise ValueError
        after = int(value)
        if not -1 <= after < 2**63:
            raise ValueError
    except ValueError:
        abort(400, description="Invalid event cursor.")
    return jsonify(
        id=scan.id,
        status=scan.status,
        log_cursor=scan.log_cursor,
        log=scan.redacted_log if after != scan.log_cursor else None,
        partial=bool(scan.result and scan.result.partial),
        reason=scan.failure_reason,
        cancel_requested=bool(scan.cancel_requested_at),
        finished_at=scan.finished_at,
    )


@web.post("/scans/<int:id>/cancel")
@login_required
def cancel_scan(id):
    from toolkit.jobs import request_cancellation

    _record(Scan, id)
    scan = request_cancellation(id)
    if scan.status == "running":
        flash("Cancellation requested. Waiting for the process tree to stop.", "info")
    return redirect(url_for("web.scan_detail", id=id), code=303)
