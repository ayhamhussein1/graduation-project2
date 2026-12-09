"""Synthetic HTTP records only: no scanner, broker or network target is executed."""

import uuid
from html.parser import HTMLParser
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from toolkit.contracts import Profile
from toolkit.extensions import db
from toolkit.models import Account, Assessment, Finding, Scan, ScanResult, Target

PROFILE = "synthetic-ui-fixed"
SERVICE = {"kind": "network", "address": "192.168.56.10", "ports": "8080"}


class ScanForms(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.current, self.forms = None, []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "form" and values.get("data-scan-submit") == "true":
            self.current = {"action": values["action"], "fields": {}}
        elif tag == "input" and self.current is not None:
            self.current["fields"][values["name"]] = values.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self.current is not None:
            self.forms.append(self.current)
            self.current = None


@pytest.fixture
def scan_ui(app, monkeypatch):
    app.config["ALLOWED_TARGETS"] = [SERVICE]
    adapter = SimpleNamespace(
        name="SYNTHETIC_UI_ONLY",
        profile=Profile(PROFILE, "SYNTHETIC_UI_ONLY", "network", 5, max_ports=1),
    )
    app.config["TOOL_ADAPTERS"] = {PROFILE: adapter}
    publisher = Mock()
    monkeypatch.setattr("toolkit.tasks.publish_scan", publisher)
    with app.app_context():
        account = db.session.scalar(db.select(Account))
        assessment = Assessment(
            name="SYNTHETIC UI assessment",
            scope_description="Fixture only; no network access.",
            created_by_id=account.id,
        )
        db.session.add(assessment)
        db.session.flush()
        target = Target(
            assessment_id=assessment.id,
            label="SYNTHETIC target",
            kind="network",
            address=SERVICE["address"],
            ports=[8080],
        )
        db.session.add(target)
        db.session.commit()
        assessment_id, target_id = assessment.id, target.id
    return SimpleNamespace(
        app=app,
        assessment_id=assessment_id,
        target_id=target_id,
        adapter=adapter,
        publisher=publisher,
    )


def form_for(client, scope):
    page = client.get(f"/assessments/{scope.assessment_id}")
    assert page.status_code == 200
    forms = ScanForms(page.get_data(as_text=True)).forms
    assert len(forms) == 1
    form = forms[0]
    form["fields"]["profile_name"] = PROFILE
    return form


def stored_scan(scope, *, status="completed", result=None, **changes):
    with scope.app.app_context():
        scan = Scan(
            assessment_id=scope.assessment_id,
            target_id=scope.target_id,
            tool_name="SYNTHETIC_UI_ONLY",
            tool_version="TEST_ONLY_VERSION",
            profile_name=PROFILE,
            status=status,
            target_snapshot={"kind": "network", "address": SERVICE["address"], "ports": [8080]},
            **changes,
        )
        db.session.add(scan)
        db.session.flush()
        if result is not None:
            db.session.add(ScanResult(scan_id=scan.id, **result))
        db.session.commit()
        return scan.id


def test_default_has_no_scan_profiles_and_history_requires_login(app, client, authenticated_client):
    assert app.config["TOOL_ADAPTERS"] == {}
    anonymous = app.test_client()
    assert anonymous.get("/history").headers["Location"].endswith("/login")
    page = authenticated_client.get("/history")
    assert page.status_code == 200 and b"No scans recorded" in page.data
    dashboard = authenticated_client.get("/")
    assert b"No scan profiles are enabled" in dashboard.data
    assert b'href="/history"' in dashboard.data


def test_approved_fixed_profile_form_uses_server_uuid_and_csrf(scan_ui, authenticated_client):
    form = form_for(authenticated_client, scan_ui)
    fields = form["fields"]
    assert fields["response_mode"] == "html"
    assert uuid.UUID(fields["request_key"]).version == 4
    assert fields["csrf_token"]
    assert fields["target_id"] == str(scan_ui.target_id)
    assert set(fields) == {
        "csrf_token",
        "response_mode",
        "request_key",
        "target_id",
        "profile_name",
    }
    assert form_for(authenticated_client, scan_ui)["fields"]["request_key"] != fields["request_key"]


@pytest.mark.parametrize("condition", ["disabled", "revoked", "kind", "port_limit"])
def test_unapproved_or_incompatible_targets_have_no_submission_form(
    scan_ui, authenticated_client, condition
):
    if condition == "disabled":
        scan_ui.app.config["TOOL_ADAPTERS"] = {}
    elif condition == "revoked":
        scan_ui.app.config["ALLOWED_TARGETS"] = []
    elif condition == "kind":
        scan_ui.adapter.profile = Profile(
            PROFILE,
            "SYNTHETIC_UI_ONLY",
            "web",
            5,
            max_ports=1,
        )
    else:
        scan_ui.app.config["ALLOWED_TARGETS"] = [{**SERVICE, "ports": "8080,8081"}]
        with scan_ui.app.app_context():
            db.session.get(Target, scan_ui.target_id).ports = [8080, 8081]
            db.session.commit()
    page = authenticated_client.get(f"/assessments/{scan_ui.assessment_id}")
    assert page.status_code == 200
    assert ScanForms(page.get_data(as_text=True)).forms == []
    scan_ui.publisher.assert_not_called()


def test_browser_submission_redirects_and_replay_keeps_one_durable_record(
    scan_ui, authenticated_client
):
    form = form_for(authenticated_client, scan_ui)
    response = authenticated_client.post(form["action"], data=form["fields"])
    assert response.status_code == 303
    replay = authenticated_client.post(form["action"], data=form["fields"])
    assert replay.status_code == 303 and replay.headers["Location"] == response.headers["Location"]
    scan_ui.publisher.assert_called_once()
    with scan_ui.app.app_context():
        scans = db.session.scalars(db.select(Scan)).all()
        assert len(scans) == 1 and scans[0].status == "queued"
        assert scans[0].result is None and not scans[0].redacted_log
    assert authenticated_client.get(response.headers["Location"]).status_code == 200
    history = authenticated_client.get(f"/history?assessment_id={scan_ui.assessment_id}")
    assert response.headers["Location"].encode() in history.data


def test_api_submission_contract_remains_json_202(scan_ui, authenticated_client):
    form = form_for(authenticated_client, scan_ui)
    form["fields"].pop("response_mode")
    response = authenticated_client.post(form["action"], data=form["fields"])
    assert response.status_code == 202 and response.is_json
    assert response.json["status"] == "queued"
    assert response.json["url"] == f"/scans/{response.json['id']}"


@pytest.mark.parametrize("change", ["csrf", "revoked", "profile", "target"])
def test_forged_or_stale_submission_cannot_bypass_admission(scan_ui, authenticated_client, change):
    form = form_for(authenticated_client, scan_ui)
    if change == "csrf":
        form["fields"]["csrf_token"] = "forged"
    elif change == "revoked":
        scan_ui.app.config["ALLOWED_TARGETS"] = []
    elif change == "profile":
        form["fields"]["profile_name"] = "arbitrary-command --untrusted"
    else:
        form["fields"]["target_id"] = "999999999999999999999999"
    response = authenticated_client.post(form["action"], data=form["fields"])
    assert response.status_code == 400 and not response.is_json
    scan_ui.publisher.assert_not_called()
    with scan_ui.app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 0


def test_broker_error_renders_truthful_failed_history_without_internal_error_text(
    scan_ui, authenticated_client
):
    form = form_for(authenticated_client, scan_ui)
    scan_ui.publisher.side_effect = RuntimeError("TEST_ONLY_SECRET_INTERNAL_PATH")
    response = authenticated_client.post(form["action"], data=form["fields"])
    assert response.status_code == 503
    assert b"broker is unavailable" in response.data
    assert b"TEST_ONLY_SECRET_INTERNAL_PATH" not in response.data
    assert b"Execution: failed" in response.data
    assert b"No conclusion stored" in response.data
    with scan_ui.app.app_context():
        scan = db.session.scalar(db.select(Scan))
        assert scan.status == "failed" and scan.result is None


def test_history_paginates_filters_and_escapes_stored_names(scan_ui, authenticated_client):
    ids = [stored_scan(scan_ui) for _ in range(27)]
    with scan_ui.app.app_context():
        account = db.session.scalar(db.select(Account))
        other = Assessment(
            name="SYNTHETIC other", created_by_id=account.id, scope_description="Test"
        )
        db.session.add(other)
        db.session.flush()
        other_id = other.id
        db.session.get(Assessment, scan_ui.assessment_id).name = "<script>synthetic_name()</script>"
        db.session.commit()
    first = authenticated_client.get("/history").get_data(as_text=True)
    second = authenticated_client.get("/history?page=2").get_data(as_text=True)
    assert first.count("data-scan-id=") == 25 and second.count("data-scan-id=") == 2
    assert f'data-scan-id="{ids[-1]}"' in first
    assert f'data-scan-id="{ids[0]}"' in second
    assert "&lt;script&gt;synthetic_name()&lt;/script&gt;" in first
    assert "<script>synthetic_name()</script>" not in first
    assert (
        b"No scans recorded" in authenticated_client.get(f"/history?assessment_id={other_id}").data
    )
    scoped = authenticated_client.get(f"/history?assessment_id={scan_ui.assessment_id}")
    assert f"assessment_id={scan_ui.assessment_id}&amp;page=2".encode() in scoped.data
    assessment_page = authenticated_client.get(f"/assessments/{scan_ui.assessment_id}")
    assert b"10 most recent records" in assessment_page.data
    assert f"/scans/{ids[-1]}".encode() in assessment_page.data


@pytest.mark.parametrize(
    "query",
    [
        "page=0",
        "page=oops",
        "page=999999999999999999999",
        "assessment_id=-1",
        "assessment_id=oops",
        "assessment_id=999999999999999999999",
    ],
)
def test_invalid_history_queries_are_rejected(authenticated_client, query):
    assert authenticated_client.get("/history?" + query).status_code == 400


def test_scan_detail_keeps_observations_separate_and_uses_execution_snapshot(
    scan_ui, authenticated_client
):
    untrusted = "<script>synthetic_evidence()</script>"
    scan_id = stored_scan(
        scan_ui,
        result={
            "conclusion": "not_tested",
            "conclusion_basis": "SYNTHETIC service observation only.",
            "parser_version": "TEST_ONLY_PARSER",
            "process_exit_code": 0,
            "structured_output": {
                "observations": [
                    {
                        "title": "SYNTHETIC TCP 8080 open",
                        "location": "tcp/8080",
                        "evidence": untrusted,
                        "source_id": "SYNTHETIC:fixture:8080",
                    }
                ],
                "findings": [],
                "provenance": {
                    "format": "xml",
                    "sha256": "a" * 64,
                    "redacted": True,
                    "filename": "/private/not-public",
                },
            },
        },
    )
    with scan_ui.app.app_context():
        db.session.get(Target, scan_ui.target_id).address = "192.168.56.99"
        db.session.commit()
    page = authenticated_client.get(f"/scans/{scan_id}").get_data(as_text=True)
    assert "Security conclusion" in page and "not tested" in page
    assert "Observations" in page and "Reported findings" not in page
    assert "bounded test outcomes, including non-detection" in page
    assert "tcp/8080" in page and "TEST_ONLY_VERSION" in page and "TEST_ONLY_PARSER" in page
    assert "SYNTHETIC service observation only." in page
    assert "&lt;script&gt;synthetic_evidence()&lt;/script&gt;" in page and untrusted not in page
    assert SERVICE["address"] in page and "192.168.56.99" not in page
    assert "a" * 64 in page and "/private/not-public" not in page


def test_partial_failure_and_uninterpreted_record_never_display_clean_result(
    scan_ui, authenticated_client
):
    failed_id = stored_scan(
        scan_ui,
        status="failed",
        result={
            "conclusion": "inconclusive",
            "partial": True,
            "conclusion_basis": "SYNTHETIC parser failure; output is incomplete.",
        },
    )
    missing_id = stored_scan(scan_ui, status="cancelled")
    failed = authenticated_client.get(f"/scans/{failed_id}")
    assert b"inconclusive" in failed.data and b"Evidence is partial" in failed.data
    missing = authenticated_client.get(f"/scans/{missing_id}")
    assert b"No interpreted result is stored" in missing.data
    assert b"not detected" not in missing.data


def test_stored_evidence_fallback_renders_escaped_finding(scan_ui, authenticated_client):
    scan_id = stored_scan(scan_ui, result={"conclusion": "inconclusive"})
    with scan_ui.app.app_context():
        result = db.session.scalar(db.select(ScanResult).where(ScanResult.scan_id == scan_id))
        db.session.add(
            Finding(
                result_id=result.id,
                title="SYNTHETIC observation",
                category="test",
                location="tcp/8080",
                evidence={"text": "<b>fixture</b>"},
                source_id="SYNTHETIC_ONLY",
            )
        )
        db.session.commit()
    page = authenticated_client.get(f"/scans/{scan_id}")
    assert b"Recorded evidence" in page.data and b"&lt;b&gt;fixture&lt;/b&gt;" in page.data


def test_environment_profiles_errors_and_namespace_scope_are_truthful(
    scan_ui, authenticated_client
):
    scan_ui.app.config["BUILTIN_LAB"] = "nmap-loopback-v1"
    scan_ui.app.config["ADAPTER_ERRORS"] = {
        "unavailable-profile": "SYNTHETIC <script>error</script>"
    }
    for path in ("/", "/environment"):
        page = authenticated_client.get(path)
        assert PROFILE.encode() in page.data
        assert b"unavailable-profile" in page.data
        assert b"&lt;script&gt;error&lt;/script&gt;" in page.data
    page = authenticated_client.get("/environment")
    assert b"18080" in page.data and b"18081" in page.data
    assert b"separate from the host" in page.data
