"""Synthetic saved history only; no scanners, processes or network services run."""

from html.parser import HTMLParser
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from toolkit.extensions import db
from toolkit.models import Account, Assessment, Scan, ScanResult, Target
from toolkit.reports import create_html_report


class HistoryHTML(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.rows, self.links, self.current_links, self.tags = [], [], [], []
        self.feed(response.get_data(as_text=True))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if tag == "tr" and "data-scan-id" in attrs:
            self.rows.append(int(attrs["data-scan-id"]))
        if tag == "a":
            self.links.append(attrs.get("href", ""))
            if attrs.get("aria-current") == "page":
                self.current_links.append(attrs.get("href"))


@pytest.fixture
def saved_history(app):
    with app.app_context():
        owner = db.session.scalar(db.select(Account))
        assessment = Assessment(
            created_by_id=owner.id,
            name="SYNTHETIC history scope",
            scope_description="TEST_ONLY stored executions, not real scans.",
        )
        other = Assessment(created_by_id=owner.id, name="SYNTHETIC other scope")
        empty = Assessment(created_by_id=owner.id, name="SYNTHETIC empty scope")
        db.session.add_all([assessment, other, empty])
        db.session.flush()
        targets = []
        for scope in (assessment, other):
            target = Target(
                assessment_id=scope.id,
                label="SYNTHETIC history target",
                kind="web",
                address="http://127.0.0.1:18080/",
                ports=[18080],
                path="/",
            )
            db.session.add(target)
            targets.append(target)
        db.session.flush()
        specs = [("nikto", "completed", "detected")] * 27 + [
            ("nmap", "failed", "inconclusive"),
            ("hydra", "cancelled", None),
            ("sqlmap", "completed", "not_detected"),
            ("sqlmap", "completed", "detected"),
            ("runner-self-test", "completed", "not_tested"),
        ]
        ids = []
        for index, (tool, status, conclusion) in enumerate(specs):
            path = "/fixed%_\\literal" if index == 29 else "/repeat"
            profile = "SYNTHETIC oldest-match" if index == 0 else "SYNTHETIC-" + tool
            scan = Scan(
                assessment_id=assessment.id,
                target_id=targets[0].id,
                tool_name=tool,
                tool_version="SYNTHETIC-1.0",
                profile_name=profile,
                status=status,
                queued_at=f"2026-09-28T02:00:{index:02d}+00:00",
                target_snapshot={"address": "http://127.0.0.1:18080" + path, "path": path},
            )
            db.session.add(scan)
            db.session.flush()
            if conclusion is not None:
                scan.result = ScanResult(
                    conclusion=conclusion,
                    partial=status == "failed",
                    conclusion_basis="SYNTHETIC saved history state only.",
                    structured_output={"synthetic": True, "findings": [], "observations": []},
                )
            ids.append(scan.id)
        foreign = Scan(
            assessment_id=other.id,
            target_id=targets[1].id,
            tool_name="nikto",
            tool_version="SYNTHETIC-1.0",
            profile_name="SYNTHETIC-foreign",
            status="completed",
            target_snapshot={"address": "http://127.0.0.1:18080/foreign"},
        )
        db.session.add(foreign)
        db.session.flush()
        foreign.result = ScanResult(conclusion="detected", structured_output={"synthetic": True})
        db.session.commit()
        return SimpleNamespace(
            assessment=assessment.id,
            other=other.id,
            empty=empty.id,
            ids=ids,
            foreign=foreign.id,
        )


def history(client, scope, **filters):
    return client.get("/history", query_string={"assessment_id": scope.assessment, **filters})


def test_history_auth_scope_and_distinct_empty_states(app, authenticated_client, saved_history):
    anonymous = app.test_client().get("/history?tool=nikto")
    assert anonymous.status_code == 302 and anonymous.headers["Location"].endswith("/login")
    response = history(authenticated_client, saved_history)
    assert response.status_code == 200
    assert saved_history.foreign not in HistoryHTML(response).rows
    assert b"32 recorded executions" in response.data
    filtered = history(authenticated_client, saved_history, status="running")
    assert filtered.status_code == 200 and b"No scans match these filters" in filtered.data
    assert b"32 recorded executions in this scope before filters" in filtered.data
    empty = authenticated_client.get(
        "/history", query_string={"assessment_id": saved_history.empty}
    )
    assert b"No scans recorded" in empty.data and b"no security conclusion" in empty.data
    assert authenticated_client.get("/history?assessment_id=999999").status_code == 404


@pytest.mark.parametrize(
    ("filters", "indexes"),
    [
        ({"tool": "nmap"}, [27]),
        ({"status": "failed"}, [27]),
        ({"conclusion": "inconclusive"}, [27]),
        ({"conclusion": "missing"}, [28]),
        ({"conclusion": "not_detected"}, [29]),
        ({"tool": "sqlmap", "status": "completed", "conclusion": "detected"}, [30]),
        ({"tool": "runner-self-test", "conclusion": "not_tested"}, [31]),
        ({"tool": "nmap", "status": "completed"}, []),
    ],
)
def test_exact_filters_combine_without_conflating_status_and_conclusion(
    authenticated_client, saved_history, filters, indexes
):
    response = history(authenticated_client, saved_history, **filters)
    assert response.status_code == 200
    assert HistoryHTML(response).rows == [saved_history.ids[index] for index in indexes]
    if filters.get("conclusion") == "inconclusive":
        assert b"Partial evidence" in response.data


def test_search_uses_literal_wildcards_and_saved_scope_before_pagination(
    app, authenticated_client, saved_history
):
    for query in ("%", "_", "\\literal", "/fixed%_", "FIXED%_"):
        response = history(authenticated_client, saved_history, q=query)
        assert HistoryHTML(response).rows == [saved_history.ids[29]], query
    response = history(authenticated_client, saved_history, q="OLDEST-MATCH")
    assert HistoryHTML(response).rows == [saved_history.ids[0]]
    with app.app_context():
        target = db.session.get(Scan, saved_history.ids[29]).target
        target.address = "http://127.0.0.1:18080/changed-after-execution"
        db.session.commit()
    assert HistoryHTML(history(authenticated_client, saved_history, q="fixed%_")).rows == [
        saved_history.ids[29]
    ]
    assert not HistoryHTML(
        history(authenticated_client, saved_history, q="changed-after-execution")
    ).rows
    assert not HistoryHTML(history(authenticated_client, saved_history, q=".*")).rows
    assert not HistoryHTML(history(authenticated_client, saved_history, q="' OR 1=1 --")).rows


def test_pagination_keeps_every_filter_counts_order_and_scope(authenticated_client, saved_history):
    response = history(
        authenticated_client,
        saved_history,
        tool="nikto",
        status="completed",
        conclusion="detected",
        q="repeat",
    )
    parsed = HistoryHTML(response)
    assert len(parsed.rows) == 25 and parsed.rows == list(reversed(saved_history.ids[2:27]))
    assert b"27 matching executions" in response.data and "Showing 1–25 of 27" in response.get_data(
        as_text=True
    )
    next_link = next(
        link for link in parsed.links if parse_qs(urlsplit(link).query).get("page") == ["2"]
    )
    assert parse_qs(urlsplit(next_link).query) == {
        "assessment_id": [str(saved_history.assessment)],
        "page": ["2"],
        "tool": ["nikto"],
        "status": ["completed"],
        "conclusion": ["detected"],
        "q": ["repeat"],
    }
    second = authenticated_client.get(next_link)
    assert HistoryHTML(second).rows == list(reversed(saved_history.ids[:2]))
    assert "Showing 26–27 of 27" in second.get_data(as_text=True)
    assert f"/history?assessment_id={saved_history.assessment}" in parsed.links
    beyond = history(authenticated_client, saved_history, tool="nikto", page="99")
    assert beyond.status_code == 200 and b"No records on this page" in beyond.data
    first_link = next(
        link
        for link in HistoryHTML(beyond).links
        if parse_qs(urlsplit(link).query).get("page") == ["1"]
    )
    assert parse_qs(urlsplit(first_link).query)["tool"] == ["nikto"]


@pytest.mark.parametrize(
    "query",
    [
        {"tool": "Nmap"},
        {"tool": "arbitrary-command"},
        {"status": "complete"},
        {"conclusion": "secure"},
        {"q": "x" * 161},
        {"q": "line\nbreak"},
        {"q": "x\x7f"},
        {"page": "0"},
        {"page": "1000001"},
        {"page": "1.0"},
        {"page": "+1"},
        {"page": " 1"},
        {"page": "١"},
        {"page": ""},
        {"assessment_id": ""},
        {"assessment_id": str(2**63)},
        {"assessment_id": str(2**80)},
        {"assessment_id": "0"},
        {"assessment_id": "١"},
        {"unknown": "ignored"},
        [("tool", "nmap"), ("tool", "nikto")],
        [("page", "1"), ("page", "2")],
        [("q", "a"), ("q", "b")],
    ],
)
def test_invalid_ambiguous_or_unbounded_history_filters_rejected(authenticated_client, query):
    assert authenticated_client.get("/history", query_string=query).status_code == 400


def test_history_escapes_stored_and_reflected_text(app, authenticated_client, saved_history):
    payload = '<img src=x onerror="SYNTHETIC()">'
    with app.app_context():
        scan = db.session.get(Scan, saved_history.ids[30])
        scan.target_snapshot = {"address": payload, "path": "/"}
        scan.assessment.name = "SYNTHETIC " + payload
        db.session.commit()
    response = history(authenticated_client, saved_history, q=payload)
    assert response.status_code == 200
    text = response.get_data(as_text=True)
    assert payload not in text and "&lt;img src=x onerror=" in text
    for tag, attrs in HistoryHTML(response).tags:
        assert tag not in {"img", "script"}
        assert not any(name.startswith("on") for name in attrs)


@pytest.mark.parametrize("id", [0, 2**63, 2**80])
def test_all_view_identifier_guards_prevent_sqlite_overflow(
    app, authenticated_client, csrf_token, id, monkeypatch
):
    token = csrf_token(authenticated_client.get("/"))
    original = db.session.get
    guarded_models = {Assessment, Scan}

    def safe_lookup(model, ident, *args, **kwargs):
        if model in guarded_models:
            assert 1 <= ident < 2**63, "Identifier reached SQL lookup before validation."
        return original(model, ident, *args, **kwargs)

    monkeypatch.setattr(db.session, "get", safe_lookup)
    for path in (
        f"/assessments/{id}",
        f"/assessments/{id}/results",
        f"/scans/{id}",
        f"/scans/{id}/events",
    ):
        assert authenticated_client.get(path).status_code == 404
    for path in (f"/assessments/{id}/targets", f"/assessments/{id}/scans", f"/scans/{id}/cancel"):
        assert authenticated_client.post(path, data={"csrf_token": token}).status_code == 404


@pytest.mark.parametrize(
    "query",
    [
        {"after": str(2**63)},
        {"after": "-2"},
        {"after": "١"},
        {"after": " 1"},
        {"after": ""},
        {"unknown": "value"},
        [("after", "0"), ("after", "1")],
    ],
)
def test_scan_cursor_rejects_ambiguous_and_out_of_range_values(
    authenticated_client, saved_history, query
):
    assert (
        authenticated_client.get(
            f"/scans/{saved_history.ids[0]}/events", query_string=query
        ).status_code
        == 400
    )


def test_read_only_history_does_not_publish_or_modify_saved_records(
    app, authenticated_client, saved_history, monkeypatch
):
    def forbidden(*args, **kwargs):
        pytest.fail("Reviewing saved history cannot publish or admit scans.")

    monkeypatch.setattr("toolkit.jobs.enqueue_scan", forbidden)
    monkeypatch.setattr("toolkit.tasks.publish_scan", forbidden)
    with app.app_context():
        before = [
            (scan.id, scan.status, scan.target_snapshot)
            for scan in db.session.scalars(db.select(Scan)).all()
        ]
    assert history(authenticated_client, saved_history, tool="nikto").status_code == 200
    with app.app_context():
        after = [
            (scan.id, scan.status, scan.target_snapshot)
            for scan in db.session.scalars(db.select(Scan)).all()
        ]
    assert before == after and app.config["ALLOWED_TARGETS"] == []


def test_results_and_report_pages_mark_assessments_navigation(
    app, authenticated_client, saved_history
):
    with app.app_context():
        report = create_html_report(saved_history.assessment, [saved_history.ids[28]])
        report_id = report.id
    for path in (
        f"/assessments/{saved_history.assessment}/results",
        f"/assessments/{saved_history.assessment}/reports",
        f"/reports/{report_id}",
    ):
        response = authenticated_client.get(path)
        assert response.status_code == 200
        assert HistoryHTML(response).current_links == ["/assessments"]
    assert HistoryHTML(authenticated_client.get("/history")).current_links == ["/history"]
