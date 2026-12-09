"""Synthetic saved evidence for pure aggregation; no scanner, file or network reads."""

from copy import deepcopy
from types import SimpleNamespace

import pytest

from toolkit.results import MAX_SCANS, aggregate_results, filter_results


def record(**changes):
    return {
        "title": "SYNTHETIC missing header",
        "tool_name": "nikto",
        "tool_version": "2.5.0",
        "target": "http://127.0.0.1:18080/",
        "location": "GET /; header=X-Test",
        "category": "HTTP response headers",
        "severity": "Low",
        "severity_basis": "Potential configuration weakness, not exploitation proof.",
        "confidence": "Tool observed",
        "verification_status": "unverified",
        "evidence": "SYNTHETIC header absent",
        "source_id": "SYNTHETIC:source-1",
        "observed_at": "2026-09-28T00:00:00+00:00",
        "recommendation": "Review header policy.",
        "references": [],
        "source_identifiers": ["fixture:item-1"],
        **changes,
    }


def scan(id=1, *, findings=None, observations=None, **changes):
    findings = [record()] if findings is None else findings
    return SimpleNamespace(
        **{
            "id": id,
            "tool_name": "nikto",
            "tool_version": "2.5.0",
            "status": "completed",
            "profile_name": "nikto-web",
            "target_snapshot": {
                "kind": "web",
                "address": "http://127.0.0.1:18080/",
                "ports": [18080],
                "path": "/",
            },
            "result": SimpleNamespace(
                partial=False,
                conclusion="detected" if findings else "not_tested",
                parser_version="SYNTHETIC-PARSER-1",
                conclusion_basis="SYNTHETIC interpretation.",
                structured_output={
                    "findings": findings,
                    "observations": observations or [],
                    "provenance": {
                        "sha256": "a" * 64,
                        "format": "json",
                        "redacted": True,
                        "bytes": 512,
                    },
                },
            ),
            **changes,
        }
    )


def test_empty_selection_does_not_invent_results():
    assert aggregate_results([]) == {
        "groups": [],
        "counts": {"findings": 0, "observations": 0, "occurrences": 0},
        "scan_count": 0,
        "unavailable_scans": [],
    }


def test_repeated_finding_groups_preserve_independent_scans_versions_and_evidence():
    first = scan()
    second = scan(
        2,
        findings=[
            record(
                tool_version="2.5.1",
                evidence="SYNTHETIC independent evidence",
                source_id="SYNTHETIC:source-2",
                observed_at="2026-09-29T00:00:00+00:00",
            )
        ],
    )
    second.result.parser_version = "SYNTHETIC-PARSER-2"
    second.tool_version = "2.5.1"
    second.result.structured_output["provenance"]["sha256"] = "b" * 64
    result = aggregate_results([second, first])
    assert result["counts"] == {"findings": 1, "observations": 0, "occurrences": 2}
    assert result["scan_count"] == 2 and result["unavailable_scans"] == []
    group = result["groups"][0]
    assert group["occurrence_count"] == 2 and len(group["id"]) == 64
    assert [source["scan_id"] for source in group["sources"]] == [1, 2]
    assert {source["tool_version"] for source in group["sources"]} == {"2.5.0", "2.5.1"}
    assert {source["parse_version"] for source in group["sources"]} == {
        "SYNTHETIC-PARSER-1",
        "SYNTHETIC-PARSER-2",
    }
    assert group["sources"][1]["evidence"] == "SYNTHETIC independent evidence"
    assert group["sources"][1]["provenance"]["sha256"] == "b" * 64
    assert all(source["synthetic"] is True for source in group["sources"])
    assert not any(key in group for key in ("cve", "cvss", "exploitability"))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("location", "GET /other; header=X-Test"),
        ("location", "tcp/18081"),
        ("target", "http://127.0.0.1:18081/"),
        ("category", "Different category"),
        ("title", "synthetic missing header"),
        ("severity", "Medium"),
        ("severity_basis", "Different impact basis"),
        ("confidence", "Manual verification"),
        ("verification_status", "tool_observed"),
        ("recommendation", "Different remediation"),
        ("references", ["https://example.invalid/reference"]),
    ],
)
def test_exact_identity_keeps_distinct_locations_case_and_classification(field, value):
    result = aggregate_results([scan(findings=[record(), record(**{field: value})])])
    assert result["counts"] == {"findings": 2, "observations": 0, "occurrences": 2}
    assert len({group["id"] for group in result["groups"]}) == 2


def test_different_tool_and_snapshot_port_never_merge_even_with_same_text_location():
    original = scan()
    other_tool = scan(2, tool_name="nmap", findings=[record(tool_name="nmap")])
    other_port = scan(3)
    other_port.target_snapshot["ports"] = [18081]
    result = aggregate_results([original, other_tool, other_port])
    assert result["counts"]["findings"] == 3
    assert {tuple(group["target_scope"]["ports"]) for group in result["groups"]} == {
        (18080,),
        (18081,),
    }


def test_identical_text_is_not_merged_between_finding_and_observation():
    result = aggregate_results([scan(observations=[record()])])
    assert result["counts"] == {"findings": 1, "observations": 1, "occurrences": 2}
    assert {group["kind"] for group in result["groups"]} == {"finding", "observation"}


def test_exact_duplicate_source_retained_once_but_changed_evidence_or_metadata_preserved():
    records = [
        record(),
        record(),
        record(evidence="SYNTHETIC changed same-source evidence"),
        record(source_identifiers=["fixture:item-2"]),
    ]
    item = scan(findings=records)
    result = aggregate_results([item, item])
    assert result["scan_count"] == 1
    assert result["counts"] == {"findings": 1, "observations": 0, "occurrences": 3}
    assert len(result["groups"][0]["sources"]) == 3


def test_stable_ids_and_order_are_independent_of_scan_or_item_iteration_order():
    first = scan(findings=[record(), record(location="GET /b")])
    second = scan(2, findings=[record(), record(location="GET /c")])
    expected = aggregate_results([first, second])
    first.result.structured_output["findings"].reverse()
    second.result.structured_output["findings"].reverse()
    assert aggregate_results([second, first]) == expected


def test_source_provenance_excludes_paths_secrets_and_unknown_metadata():
    item = scan()
    item.result.structured_output["provenance"].update(
        {
            "filename": "/private/NEVER_EXPOSE",
            "path": "C:\\private\\NEVER_EXPOSE",
            "secret": "NEVER_EXPOSE_SECRET",
            "nested": {"command": "NEVER_EXPOSE"},
        }
    )
    result = aggregate_results([item])
    assert "NEVER_EXPOSE" not in repr(result)
    assert set(result["groups"][0]["sources"][0]["provenance"]) == {
        "sha256",
        "format",
        "redacted",
        "bytes",
    }


def test_aggregation_and_filtering_do_not_mutate_saved_inputs():
    item = scan()
    before = deepcopy(item.result.structured_output)
    aggregated = aggregate_results([item])
    selected = filter_results(aggregated["groups"], tool="nikto")
    selected[0]["references"].append("changed output only")
    selected[0]["target_scope"]["ports"].append(18081)
    selected[0]["sources"][0]["source_identifiers"].append("changed output only")
    assert item.result.structured_output == before
    assert item.target_snapshot["ports"] == [18080]


@pytest.mark.parametrize(
    "state", ["queued", "running", "failed", "cancelled", "timed_out", "interrupted"]
)
def test_stopped_or_pending_scans_are_explicit_and_valid_partial_evidence_retained(state):
    item = scan(status=state)
    item.result.partial = True
    item.result.conclusion = "inconclusive"
    result = aggregate_results([item])
    assert result["counts"]["occurrences"] == 1
    unavailable = result["unavailable_scans"][0]
    assert unavailable["scan_id"] == 1 and unavailable["execution_status"] == state
    assert unavailable["partial"] is True and unavailable["conclusion"] == "inconclusive"
    assert len(unavailable["reasons"]) == 3
    source = result["groups"][0]["sources"][0]
    assert source["partial"] is True and source["execution_status"] == state


def test_missing_result_and_missing_structured_kind_are_explicit_without_relational_guess():
    missing = scan(result=None)
    legacy = scan(2)
    legacy.result.structured_output = {}
    legacy.result.findings = [SimpleNamespace(title="Could be observation or finding")]
    result = aggregate_results([missing, legacy])
    assert result["groups"] == [] and result["scan_count"] == 2
    assert result["unavailable_scans"][0]["reasons"] == ["No interpreted result is stored."]
    assert "does not distinguish" in result["unavailable_scans"][1]["reasons"][0]


@pytest.mark.parametrize("case", ["partial", "failed"])
def test_incomplete_execution_never_aggregated_as_non_detection(case):
    item = scan(findings=[], observations=[record()])
    item.result.conclusion = "not_detected"
    if case == "partial":
        item.result.partial = True
    else:
        item.status = "failed"
    result = aggregate_results([item])
    assert result["groups"] == []
    assert (
        "Incomplete execution cannot establish non-detection."
        in result["unavailable_scans"][0]["reasons"]
    )


def test_completed_inventory_and_limited_negative_are_available_without_inventing_findings():
    inventory = scan(findings=[], observations=[record()])
    negative = scan(2, findings=[], observations=[record(title="SYNTHETIC limited negative")])
    negative.result.conclusion = "not_detected"
    result = aggregate_results([inventory, negative])
    assert result["counts"] == {"findings": 0, "observations": 2, "occurrences": 2}
    assert result["unavailable_scans"] == []


def test_invalid_item_is_not_silent_and_does_not_hide_a_valid_neighbor():
    item = scan(findings=[record(), {"title": "SYNTHETIC missing source"}])
    result = aggregate_results([item])
    assert result["counts"]["findings"] == 1
    assert result["unavailable_scans"][0]["reasons"] == [
        "Stored evidence has missing or invalid source fields."
    ]


@pytest.mark.parametrize(
    "case",
    [
        "nonobject",
        "bad_collection",
        "invalid_provenance",
        "nonfinite",
        "oversized",
        "no_detection_evidence",
    ],
)
def test_malformed_or_excessive_stored_results_have_explicit_unavailability(case):
    item = scan()
    if case == "nonobject":
        item.result.structured_output = []
    elif case == "bad_collection":
        item.result.structured_output["findings"] = {"unexpected": True}
    elif case == "invalid_provenance":
        item.result.structured_output["provenance"]["sha256"] = "/private/NEVER_EXPOSE"
    elif case == "nonfinite":
        item.result.structured_output["invalid"] = float("nan")
    elif case == "oversized":
        item.result.structured_output["findings"][0]["evidence"] = "x" * 1_048_577
    else:
        item.result.structured_output["findings"] = []
    result = aggregate_results([item])
    assert result["groups"] == [] and result["unavailable_scans"]
    assert "NEVER_EXPOSE" not in repr(result)


def test_input_scan_limit_and_invalid_id_fail_explicitly():
    with pytest.raises(ValueError, match="at most"):
        aggregate_results([scan()] * (MAX_SCANS + 1))
    with pytest.raises(ValueError, match="identifier"):
        aggregate_results([scan(id=True)])


def test_filter_combines_exact_enums_and_literal_case_insensitive_search():
    groups = aggregate_results(
        [scan(findings=[record(), record(severity="High")], observations=[record()])]
    )["groups"]
    filtered = filter_results(
        groups, tool="nikto", severity="Low", kind="finding", query="HEADER ABSENT"
    )
    assert len(filtered) == 1 and filtered[0]["kind"] == "finding"
    assert filter_results(groups, query=".*") == []
    assert filter_results(groups, query="fixture:item-1") == groups
    assert filter_results(groups, tool="hydra") == []
    assert filter_results(groups, query=" ") == groups


def test_query_and_evidence_remain_plain_text_for_template_autoescape():
    literal = '<script>alert("SYNTHETIC")</script>'
    groups = aggregate_results([scan(findings=[record(evidence=literal)])])["groups"]
    selected = filter_results(groups, query="<script>")
    assert len(selected) == 1 and selected[0]["sources"][0]["evidence"] == literal
    assert filter_results(groups, query="&lt;script&gt;") == []


@pytest.mark.parametrize(
    "options",
    [
        {"tool": "NMAP"},
        {"tool": "nmap;whoami"},
        {"severity": "critical"},
        {"kind": "all"},
        {"query": "x" * 161},
        {"query": "bad\x00query"},
        {"query": "bad\tquery"},
        {"query": "bad\nquery"},
        {"query": "bad\x7fquery"},
        {"query": None},
    ],
)
def test_invalid_filters_rejected_without_interpretation(options):
    with pytest.raises(ValueError):
        filter_results([], **options)


def test_actual_ephemeral_lab_evidence_is_not_marked_synthetic_by_word_lab_alone():
    actual_style = record(
        title="SSH credential accepted for dedicated ephemeral lab account",
        source_id="scan:42#hydra",
        evidence="Generated lab candidates were tested.",
    )
    item = scan(findings=[actual_style])
    result = aggregate_results([item])
    assert result["groups"][0]["sources"][0]["synthetic"] is False


def test_conflicting_saved_tool_versions_are_both_preserved_and_marked_unavailable():
    item = scan(findings=[record(tool_version="2.5.1")])
    result = aggregate_results([item])
    source = result["groups"][0]["sources"][0]
    assert source["tool_version"] == "2.5.1" and source["scan_tool_version"] == "2.5.0"
    assert result["unavailable_scans"][0]["reasons"] == [
        "Stored source and scan tool versions differ."
    ]
