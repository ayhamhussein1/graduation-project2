"""Synthetic same-host/port profile-routing records; no scanner or broker runs."""

import uuid
from html.parser import HTMLParser
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from toolkit.contracts import PROFILES, TargetSpec
from toolkit.extensions import db
from toolkit.models import Account, Assessment, Scan, Target


class TargetForms(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.current, self.forms = None, {}
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("data-scan-submit") == "true":
            self.current = {"profiles": [], "fields": {}}
        elif self.current is not None:
            if tag == "option":
                self.current["profiles"].append(attrs["value"])
            elif tag == "input":
                self.current["fields"][attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self.current is not None:
            self.forms[int(self.current["fields"]["target_id"])] = self.current
            self.current = None


@pytest.fixture
def web_scenarios(app, monkeypatch):
    paths = {
        "root": "/",
        "vulnerable": "/sql/vulnerable",
        "fixed": "/sql/fixed",
        "unrelated": "/unrelated",
    }
    specs = {
        name: TargetSpec("web", "http://127.0.0.1:18080" + path, (18080,), path)
        for name, path in paths.items()
    }
    app.config["ALLOWED_TARGETS"] = [
        {"kind": "web", "address": spec.address, "ports": "18080"} for spec in specs.values()
    ]
    app.config["TOOL_ADAPTERS"] = {
        "nikto-web": SimpleNamespace(
            name="SYNTHETIC_NIKTO", profile=PROFILES["nikto-web"], targets=(specs["root"],)
        ),
        "sqlmap-get": SimpleNamespace(
            name="SYNTHETIC_SQLMAP",
            profile=PROFILES["sqlmap-get"],
            targets=(specs["vulnerable"], specs["fixed"]),
        ),
    }
    publisher = Mock()
    monkeypatch.setattr("toolkit.tasks.publish_scan", publisher)
    with app.app_context():
        account = db.session.scalar(db.select(Account))
        assessment = Assessment(
            name="SYNTHETIC exact-profile routes",
            scope_description="TEST_ONLY: no service is contacted.",
            created_by_id=account.id,
        )
        db.session.add(assessment)
        db.session.flush()
        targets = {}
        for name, spec in specs.items():
            target = Target(
                assessment_id=assessment.id,
                label="SYNTHETIC " + name,
                kind=spec.kind,
                address=spec.address,
                ports=list(spec.ports),
                path=spec.path,
            )
            db.session.add(target)
            db.session.flush()
            targets[name] = target.id
        db.session.commit()
        assessment_id = assessment.id
    return SimpleNamespace(
        app=app,
        url=f"/assessments/{assessment_id}",
        targets=targets,
        specs=specs,
        publisher=publisher,
    )


def test_each_web_path_offers_only_its_exact_profile(web_scenarios, authenticated_client):
    response = authenticated_client.get(web_scenarios.url)
    assert response.status_code == 200
    forms = TargetForms(response.get_data(as_text=True)).forms
    assert set(forms) == {web_scenarios.targets[key] for key in ("root", "vulnerable", "fixed")}
    for scenario in ("root", "vulnerable", "fixed"):
        expected = "nikto-web" if scenario == "root" else "sqlmap-get"
        assert forms[web_scenarios.targets[scenario]]["profiles"] == [expected]
    web_scenarios.publisher.assert_not_called()


@pytest.mark.parametrize(
    "scenario,profile",
    [
        ("root", "sqlmap-get"),
        ("vulnerable", "nikto-web"),
        ("fixed", "nikto-web"),
        ("unrelated", "sqlmap-get"),
        ("unrelated", "nikto-web"),
    ],
)
def test_allowlisted_cross_profile_request_is_rejected_before_storage_or_publication(
    web_scenarios,
    authenticated_client,
    csrf_token,
    scenario,
    profile,
):
    response = authenticated_client.post(
        web_scenarios.url + "/scans",
        data={
            "csrf_token": csrf_token(authenticated_client.get(web_scenarios.url)),
            "target_id": str(web_scenarios.targets[scenario]),
            "profile_name": profile,
            "request_key": str(uuid.uuid4()),
        },
    )
    assert response.status_code == 400 and response.is_json
    web_scenarios.publisher.assert_not_called()
    with web_scenarios.app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 0


@pytest.mark.parametrize("scenario", ["root", "vulnerable", "fixed"])
def test_exact_supported_path_admits_only_a_durable_queued_record(
    web_scenarios,
    authenticated_client,
    scenario,
):
    page = authenticated_client.get(web_scenarios.url)
    form = TargetForms(page.get_data(as_text=True)).forms[web_scenarios.targets[scenario]]
    fields = {**form["fields"], "profile_name": form["profiles"][0]}
    fields.pop("response_mode")
    response = authenticated_client.post(web_scenarios.url + "/scans", data=fields)
    assert response.status_code == 202 and response.json["status"] == "queued"
    web_scenarios.publisher.assert_called_once()
    with web_scenarios.app.app_context():
        scan = db.session.get(Scan, response.json["id"])
        assert scan.target_id == web_scenarios.targets[scenario]
        assert scan.target_snapshot["address"] == web_scenarios.specs[scenario].address
        assert scan.target_snapshot["path"] == web_scenarios.specs[scenario].path
        assert scan.result is None and scan.tool_name.startswith("SYNTHETIC_")


def test_old_form_cannot_bypass_changed_adapter_scope(web_scenarios, authenticated_client):
    page = authenticated_client.get(web_scenarios.url)
    form = TargetForms(page.get_data(as_text=True)).forms[web_scenarios.targets["vulnerable"]]
    fields = {**form["fields"], "profile_name": "sqlmap-get"}
    web_scenarios.app.config["TOOL_ADAPTERS"]["sqlmap-get"].targets = (
        web_scenarios.specs["fixed"],
    )
    response = authenticated_client.post(web_scenarios.url + "/scans", data=fields)
    assert response.status_code == 400
    web_scenarios.publisher.assert_not_called()
    with web_scenarios.app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 0
