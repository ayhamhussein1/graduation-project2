"""Read-only review of synthetic saved evidence; no scanner or broker runs."""

from copy import deepcopy
from html.parser import HTMLParser
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import event

from toolkit.extensions import db
from toolkit.models import Account, Assessment, Scan, ScanResult, Target


class ReviewHTML(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.groups, self.links, self.tags = [], [], []
        self.current = None
        self.feed(response.get_data(as_text=True))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if tag == "article" and "data-result-kind" in attrs:
            self.current = {"kind": attrs["data-result-kind"], "text": "", "links": []}
        if tag == "a":
            self.links.append(attrs.get("href", ""))
            if self.current is not None:
                self.current["links"].append(attrs.get("href", ""))

    def handle_data(self, value):
        if self.current is not None:
            self.current["text"] += value

    def handle_endtag(self, tag):
        if tag == "article" and self.current is not None:
            self.groups.append(self.current)
            self.current = None


def evidence(tool, source, *, observation=False):
    return {
        "title": "Open service inventory" if observation else "Missing frame protection",
        "tool_name": tool,
        "tool_version": "TEST_ONLY-1.0",
        "target": "127.0.0.1",
        "location": "tcp://127.0.0.1:18080" if observation else "http://127.0.0.1:18080/",
        "category": "service" if observation else "response_header",
        "evidence": "SYNTHETIC evidence " + source,
        "source_id": "SYNTHETIC-" + source,
        "source_identifiers": ["TEST_ONLY-record-" + source],
        "observed_at": "2026-09-28T01:02:03+00:00",
        "severity": "Informational" if observation else "Low",
        "severity_basis": "TEST_ONLY classification; no confirmed exploitation.",
        "confidence": "TEST_ONLY source assertion",
        "recommendation": "Inspect the source within the approved laboratory.",
        "references": ["TEST_ONLY reference"],
        "verification_status": "unverified",
    }


def add_scan(assessment_id, target_id, index, item=None, *, status="completed", partial=False):
    scan = Scan(
        assessment_id=assessment_id,
        target_id=target_id,
        tool_name=item["tool_name"] if item else "nikto",
        tool_version="TEST_ONLY-1.0",
        profile_name="SYNTHETIC-saved-record",
        status=status,
        target_snapshot={"kind": "web", "address": "127.0.0.1", "ports": [18080], "path": "/"},
        queued_at=f"2026-09-28T01:{index // 60:02d}:{index % 60:02d}+00:00",
    )
    db.session.add(scan)
    db.session.flush()
    if item is not None:
        observation = item["tool_name"] == "nmap"
        scan.result = ScanResult(
            conclusion="inconclusive" if partial else "not_detected" if observation else "detected",
            conclusion_basis="TEST_ONLY bounded evidence; no general security assurance.",
            partial=partial,
            parser_version="TEST_ONLY-parser-v1",
            structured_output={
                "findings": [] if observation else [deepcopy(item)],
                "observations": [deepcopy(item)] if observation else [],
                "provenance": {
                    "sha256": "a" * 64,
                    "format": "json",
                    "redacted": True,
                    "filename": "/private/TEST_ONLY-secret-path.json",
                },
            },
        )
    return scan


@pytest.fixture
def records(app):
    with app.app_context():
        account = db.session.scalar(db.select(Account))
        assessment = Assessment(
            name="SYNTHETIC results UI",
            created_by_id=account.id,
            scope_description="TEST_ONLY records; no service contacted or approved.",
        )
        foreign = Assessment(name="SYNTHETIC foreign", created_by_id=account.id)
        empty = Assessment(name="SYNTHETIC empty", created_by_id=account.id)
        db.session.add_all([assessment, foreign, empty])
        db.session.flush()
        target = Target(
            assessment_id=assessment.id,
            label="SYNTHETIC saved scope",
            kind="web",
            address="http://127.0.0.1:18080/",
            ports=[18080],
            path="/",
        )
        other_target = Target(
            assessment_id=foreign.id,
            label="SYNTHETIC foreign scope",
            kind="web",
            address="http://127.0.0.1:18080/",
            ports=[18080],
            path="/",
        )
        db.session.add_all([target, other_target])
        db.session.flush()
        first = add_scan(assessment.id, target.id, 1, evidence("nikto", "first"))
        second = add_scan(assessment.id, target.id, 2, evidence("nikto", "source-specific needle"))
        observation = add_scan(
            assessment.id, target.id, 3, evidence("nmap", "inventory", observation=True)
        )
        failed = add_scan(assessment.id, target.id, 4, status="failed")
        foreign_item = evidence("nikto", "FOREIGN-PRIVATE-EVIDENCE")
        foreign_item["title"] = "FOREIGN-PRIVATE-TITLE"
        other_scan = add_scan(foreign.id, other_target.id, 5, foreign_item)
        db.session.commit()
        return SimpleNamespace(
            assessment_id=assessment.id,
            target_id=target.id,
            url=f"/assessments/{assessment.id}/results",
            empty_url=f"/assessments/{empty.id}/results",
            first=first.id,
            second=second.id,
            observation=observation.id,
            failed=failed.id,
            foreign_scan=other_scan.id,
        )


def test_review_requires_login_and_existing_bounded_assessment(
    client, authenticated_client, records
):
    # A separate client has no authenticated session.
    response = client.application.test_client().get(records.url)
    assert response.status_code == 302 and "/login" in response.headers["Location"]
    for identifier in (0, 999999, 2**63, 2**80):
        assert authenticated_client.get(f"/assessments/{identifier}/results").status_code == 404


def test_review_groups_keep_all_sources_and_distinguish_observations(authenticated_client, records):
    response = authenticated_client.get(records.url)
    assert response.status_code == 200
    page = ReviewHTML(response)
    assert [group["kind"] for group in page.groups] == ["finding", "observation"]
    finding, observation = page.groups
    assert "2 source occurrences" in finding["text"]
    assert "1 source occurrence" in observation["text"]
    assert {f"/scans/{records.first}", f"/scans/{records.second}"} <= set(finding["links"])
    for value in (
        "SYNTHETIC-first",
        "SYNTHETIC-source-specific needle",
        "TEST_ONLY-record-first",
        "2026-09-28T01:02:03+00:00",
        "TEST_ONLY-parser-v1",
        "TEST_ONLY-1.0",
        "Synthetic test evidence",
        "a" * 64,
    ):
        assert value in finding["text"]
    text = response.get_data(as_text=True)
    assert "FOREIGN-PRIVATE" not in text
    assert f'/scans/{records.foreign_scan}"' not in text
    assert "/private/TEST_ONLY-secret-path.json" not in text
    assert "Evidence from scans 1–4 of 4" in text
    assert "Counts are not unique totals for the entire assessment" in text
    assert "Execution and evidence limitations" in text
    assert "No interpreted result is stored." in text


@pytest.mark.parametrize(
    ("query", "kinds"),
    [
        ({"tool": "nikto"}, ["finding"]),
        ({"tool": "nmap"}, ["observation"]),
        ({"severity": "Low"}, ["finding"]),
        ({"severity": "Informational"}, ["observation"]),
        ({"kind": "observation"}, ["observation"]),
        ({"kind": "finding", "tool": "nmap"}, []),
        ({"tool": "nikto", "severity": "Low", "kind": "finding"}, ["finding"]),
    ],
)
def test_filters_select_groups_without_hiding_failures(authenticated_client, records, query, kinds):
    response = authenticated_client.get(records.url, query_string=query)
    assert response.status_code == 200
    assert [group["kind"] for group in ReviewHTML(response).groups] == kinds
    assert "Execution and evidence limitations" in response.get_data(as_text=True)
    assert f'/scans/{records.failed}"' in response.get_data(as_text=True)


def test_source_search_retains_other_occurrences_and_treats_regex_as_text(
    authenticated_client, records
):
    response = authenticated_client.get(records.url, query_string={"q": "SOURCE-SPECIFIC NEEDLE"})
    page = ReviewHTML(response)
    assert len(page.groups) == 1
    assert {f"/scans/{records.first}", f"/scans/{records.second}"} <= set(page.groups[0]["links"])
    assert "SYNTHETIC-first" in page.groups[0]["text"]
    response = authenticated_client.get(records.url, query_string={"q": ".*"})
    assert not ReviewHTML(response).groups
    assert "No results match these filters" in response.get_data(as_text=True)


@pytest.mark.parametrize(
    "query",
    [
        {"tool": "arbitrary"},
        {"severity": "low"},
        {"kind": "vulnerability"},
        {"q": "a" * 161},
        {"q": "line\nbreak"},
        {"q": "bad\x7fvalue"},
        {"page": "0"},
        {"page": "1000001"},
        {"page": "NaN"},
        {"command": "ignored-input-must-be-rejected"},
        [("tool", "nikto"), ("tool", "nmap")],
    ],
)
def test_invalid_or_ambiguous_filters_rejected(authenticated_client, records, query):
    assert authenticated_client.get(records.url, query_string=query).status_code == 400


def test_empty_review_and_missing_page_do_not_claim_security(authenticated_client, records):
    response = authenticated_client.get(records.empty_url)
    assert response.status_code == 200
    assert "No evidence to review" in response.get_data(as_text=True)
    assert "An empty assessment establishes no security conclusion" in response.get_data(
        as_text=True
    )
    assert authenticated_client.get(records.url + "?page=2").status_code == 404


def test_all_saved_evidence_is_escaped_and_not_used_as_links(app, authenticated_client, records):
    payload = '<img src=x onerror="alert(1)">'
    with app.app_context():
        scan = db.session.get(Scan, records.first)
        structured = deepcopy(scan.result.structured_output)
        item = structured["findings"][0]
        for key in (
            "title",
            "evidence",
            "source_id",
            "severity_basis",
            "recommendation",
            "confidence",
        ):
            item[key] = "SYNTHETIC " + payload
        item["references"] = ["javascript:alert(1)", "<script>alert(2)</script>"]
        item["source_identifiers"] = [payload]
        scan.result.structured_output = structured
        scan.result.conclusion_basis = payload
        db.session.commit()
    response = authenticated_client.get(records.url, query_string={"q": payload})
    assert response.status_code == 200
    assert len(ReviewHTML(response).groups) == 1
    text = response.get_data(as_text=True)
    assert payload not in text
    assert "&lt;img src=x onerror=" in text
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in text
    for tag, attrs in ReviewHTML(response).tags:
        assert tag not in {"img", "script"}
        assert not any(name.lower().startswith("on") for name in attrs)
        assert not attrs.get("href", "").startswith("javascript:")


def test_partial_source_keeps_evidence_with_inconclusive_state(app, authenticated_client, records):
    with app.app_context():
        partial = add_scan(
            records.assessment_id,
            records.target_id,
            6,
            evidence("nikto", "partial-sample"),
            status="timed_out",
            partial=True,
        )
        db.session.commit()
        partial_id = partial.id
    response = authenticated_client.get(records.url)
    finding = ReviewHTML(response).groups[0]
    assert f"/scans/{partial_id}" in finding["links"]
    for value in ("SYNTHETIC-partial-sample", "Partial evidence", "inconclusive", "timed out"):
        assert value in finding["text"]
    assert "Its evidence cannot establish a clean target" in finding["text"]


def test_pagination_limits_loaded_evidence_preserves_filters_and_dedups_only_selection(
    app, authenticated_client, records
):
    with app.app_context():
        for index in range(5, 52):
            add_scan(
                records.assessment_id, records.target_id, index, evidence("nikto", f"page-{index}")
            )
        db.session.commit()
        statements = []

        def capture(connection, cursor, statement, parameters, context, executemany):
            statements.append((statement, parameters))

        event.listen(db.engine, "before_cursor_execute", capture)
        try:
            response = authenticated_client.get(
                records.url, query_string={"tool": "nikto", "q": "SYNTHETIC"}
            )
        finally:
            event.remove(db.engine, "before_cursor_execute", capture)
    text = response.get_data(as_text=True)
    assert "Evidence from scans 1–50 of 51" in text
    first_page = ReviewHTML(response)
    assert "48 source occurrences" in first_page.groups[0]["text"]
    assert "SYNTHETIC-page-51" not in text
    next_link = next(
        link for link in first_page.links if parse_qs(urlsplit(link).query).get("page") == ["2"]
    )
    assert parse_qs(urlsplit(next_link).query)["tool"] == ["nikto"]
    assert parse_qs(urlsplit(next_link).query)["q"] == ["SYNTHETIC"]
    result_queries = [(sql, params) for sql, params in statements if "FROM scan_results" in sql]
    assert len(result_queries) == 1 and len(result_queries[0][1]) == 50
    assert not any("FROM findings" in sql for sql, _ in statements)
    second = authenticated_client.get(next_link)
    assert "Evidence from scans 51–51 of 51" in second.get_data(as_text=True)
    assert "SYNTHETIC-page-51" in second.get_data(as_text=True)
    assert "1 source occurrence" in ReviewHTML(second).groups[0]["text"]
    assert any(
        parse_qs(urlsplit(link).query).get("page") == ["1"] for link in ReviewHTML(second).links
    )


def test_review_reads_saved_results_without_admission_or_mutation(
    app, authenticated_client, records, monkeypatch
):
    def forbidden(*args, **kwargs):
        pytest.fail("Reading saved results must not admit or publish a job.")

    monkeypatch.setattr("toolkit.jobs.enqueue_scan", forbidden)
    monkeypatch.setattr("toolkit.tasks.publish_scan", forbidden)
    with app.app_context():
        before = [
            (
                scan.id,
                scan.status,
                scan.target_snapshot,
                scan.result.structured_output if scan.result else None,
            )
            for scan in db.session.scalars(db.select(Scan)).all()
        ]
    assert authenticated_client.get(records.url).status_code == 200
    with app.app_context():
        after = [
            (
                scan.id,
                scan.status,
                scan.target_snapshot,
                scan.result.structured_output if scan.result else None,
            )
            for scan in db.session.scalars(db.select(Scan)).all()
        ]
    assert before == after
    assert app.config["ALLOWED_TARGETS"] == []


@pytest.mark.parametrize(
    "generation",
    ["nmap-loopback-v1", "nmap-nikto-loopback-v1", "web-sql-loopback-v1", "four-tool-loopback-v1"],
)
def test_supported_lab_generations_keep_scope_notice(
    app, authenticated_client, records, monkeypatch, generation
):
    app.config["BUILTIN_LAB"] = generation
    monkeypatch.setattr(
        "toolkit.views.diagnose",
        lambda: {"python": "TEST_ONLY", "platform": "TEST_ONLY", "tools": {}, "packages": {}},
    )
    assessment = authenticated_client.get(f"/assessments/{records.assessment_id}").get_data(
        as_text=True
    )
    assert records.url in assessment
    assert "Host services and accounts are outside this lab" in assessment
    environment = authenticated_client.get("/environment").get_data(as_text=True)
    assert "namespace&#39;s 127.0.0.1" in environment or "namespace's 127.0.0.1" in environment
    assert "No scans performed by this diagnostic page" in environment
