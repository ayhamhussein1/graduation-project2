"""Synthetic SQLMap process doubles; no scanners, listeners, broker or SSH."""

import hashlib
import io
import json
import sqlite3
import stat
import threading
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import quote

import pytest

from toolkit import lab_runner as lab
from toolkit import sqlmap_lab as sql

POSITIVE = """        {1.8.7#stable}
[10:00:00] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause'
sqlmap identified the following injection point(s) with a total of 20 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 42=42
---
do you want to exploit this SQL injection? [Y/n] N
[*] ending @ 10:00:01 /2026-09-28/
"""
NEGATIVE = """        {1.8.7#stable}
[10:00:00] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause'
[10:00:01] [CRITICAL] all tested parameters do not appear to be injectable.
[*] ending @ 10:00:01 /2026-09-28/
"""


@pytest.fixture(autouse=True)
def no_real_process_or_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unit tests cannot run SQLMap or start network listeners.")

    monkeypatch.setattr(sql.subprocess, "Popen", forbidden)
    monkeypatch.setattr(sql.subprocess, "run", forbidden)
    monkeypatch.setattr(sql.lab.socket, "socket", forbidden)
    monkeypatch.setattr(sql.http.client, "HTTPConnection", forbidden)


@pytest.fixture
def database():
    store = sql.PublicDatabase()
    yield store
    store.close()


def test_synthetic_boolean_defect_and_parameter_bound_control_differ(database):
    assert sql.ITEM in database.response("vulnerable", "1")
    assert sql.ITEM in database.response("vulnerable", "1 AND 5=5")
    assert database.response("vulnerable", "1 AND 5=6") == sql.NO_ITEMS
    assert sql.ITEM in database.response("fixed", "1")
    assert database.response("fixed", "1 AND 5=5") == sql.NO_ITEMS
    assert database.response("fixed", "1 AND 5=6") == sql.NO_ITEMS


@pytest.mark.parametrize(
    "query",
    [
        "DELETE FROM public_items",
        "INSERT INTO public_items VALUES (3, 'PRIVATE')",
        "SELECT name FROM sqlite_master",
        "ATTACH DATABASE 'outside.db' AS other",
        "SELECT load_extension('outside')",
    ],
)
def test_fixture_cannot_modify_enumerate_or_read_external_database(
    database, query, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(sqlite3.Error):
        database.connection.execute(query)
    assert not list(tmp_path.iterdir())
    assert sql.ITEM in database.response("fixed", "1")


def make_handler(database, path, method="GET", headers=None):
    server = SimpleNamespace(
        database=database,
        audit=[],
        violation=False,
        audit_lock=threading.Lock(),
        allowed_path=sql.PATHS["vulnerable"],
    )
    handler = object.__new__(sql.SQLHandler)
    handler.path = path
    handler.command = method
    handler.headers = {"Host": "127.0.0.1:18080", **(headers or {})}
    handler.server = server
    handler.send_response = Mock()
    handler.send_header = Mock()
    handler.end_headers = Mock()
    handler.wfile = io.BytesIO()
    return handler


def test_request_audit_preserves_only_actual_exact_scope_requests(database):
    path = "/sql/vulnerable?id=" + quote("1 AND 5=5", safe="")
    handler = make_handler(database, path)
    handler.do_GET()
    handler.send_response.assert_called_once_with(200)
    body = handler.wfile.getvalue()
    assert sql.ITEM in body
    assert handler.server.audit == [
        {
            "method": "GET",
            "url": sql.ORIGIN + path,
            "status": 200,
            "response_sha256": hashlib.sha256(body).hexdigest(),
            "response_bytes": len(body),
        }
    ]
    assert not handler.server.violation


@pytest.mark.parametrize(
    "path,method,headers",
    [
        ("/sql/fixed?id=1", "GET", {}),
        ("/other?id=1", "GET", {}),
        ("/sql/vulnerable?id=1&extra=2", "GET", {}),
        ("/sql/vulnerable?id=1&id=2", "GET", {}),
        ("/sql/vulnerable?unknown=1", "GET", {}),
        ("/sql/vulnerable?id=", "GET", {}),
        ("/sql/vulnerable?id=%00", "GET", {}),
        ("/sql/vulnerable?id=" + "1" * 2049, "GET", {}),
        ("http://outside.invalid/sql/vulnerable?id=1", "GET", {}),
        ("/sql/vulnerable?id=1", "POST", {}),
        ("/sql/vulnerable?id=1", "GET", {"Host": "outside.invalid"}),
        ("/sql/vulnerable?id=1", "GET", {"Authorization": "TEST_ONLY_SECRET"}),
        ("/sql/vulnerable?id=1", "GET", {"Cookie": "TEST_ONLY_SECRET"}),
        ("/sql/vulnerable?id=1", "GET", {"Content-Length": "1"}),
    ],
)
def test_outside_scope_requests_are_rejected_and_make_run_inconclusive(
    database, path, method, headers
):
    handler = make_handler(database, path, method, headers)
    handler._sql_request(method)
    handler.send_response.assert_called_once_with(400)
    assert handler.server.violation and handler.server.audit[0]["status"] == 400
    assert b"TEST_ONLY_SECRET" not in handler.wfile.getvalue()


def test_request_limit_stops_growth_and_signals_failed_scope(database, monkeypatch):
    monkeypatch.setattr(sql, "REQUEST_LIMIT", 1)
    handler = make_handler(database, "/sql/vulnerable?id=1")
    handler.do_GET()
    handler.do_GET()
    assert len(handler.server.audit) == 1
    assert handler.server.violation
    assert handler.send_response.call_args.args == (429,)


def test_preflight_verifies_both_endpoints_without_scanner(database, monkeypatch):
    calls = []

    def probe(path, value):
        calls.append((path, value))
        return database.response(next(key for key, val in sql.PATHS.items() if val == path), value)

    monkeypatch.setattr(sql, "_probe", probe)
    assert sql.verify_service() == {
        "vulnerable_true_false_verified": True,
        "fixed_parameter_binding_verified": True,
    }
    assert len(calls) == 6
    monkeypatch.setattr(sql, "_probe", lambda *args: sql.ITEM)
    with pytest.raises(lab.LabError, match="comparison failed"):
        sql.verify_service()


@pytest.mark.parametrize(
    "scenario,console,detection",
    [("vulnerable", POSITIVE, "detected"), ("fixed", NEGATIVE, "not_detected")],
)
def test_completion_uses_actual_markers_not_the_known_fixture_scenario(
    scenario, console, detection
):
    result = sql._completion(console, 0, scenario)
    assert result["detection"] == detection and result["normal_end"]
    opposite = "fixed" if scenario == "vulnerable" else "vulnerable"
    assert sql._completion(console, 0, opposite)["detection"] == detection


@pytest.mark.parametrize(
    "console,exit_code",
    [
        (POSITIVE, 1),
        (POSITIVE.replace("{1.8.7#stable}", "{2.0}"), 0),
        (POSITIVE.split("[*] ending")[0], 0),
        (POSITIVE.replace("Parameter: id (GET)", "Parameter: other (GET)"), 0),
        (POSITIVE + "[CRITICAL] connection timed out\n", 0),
        (POSITIVE + "[ERROR] tool failure\n", 0),
        (POSITIVE + "time limit reached\n", 0),
        (POSITIVE + "HTTP error codes detected during run\n", 0),
        (POSITIVE.replace("[Y/n] N", "[Y/n] Y"), 0),
        (POSITIVE.replace("do you want to exploit this SQL injection? [Y/n] N\n", ""), 0),
        (POSITIVE + "[INFO] actively fingerprinting SQLite\n", 0),
        (NEGATIVE.replace("all tested parameters do not appear to be injectable", "stopped"), 0),
        (POSITIVE + NEGATIVE, 0),
    ],
)
def test_failed_partial_ambiguous_or_wrong_version_output_is_not_a_conclusion(console, exit_code):
    with pytest.raises(lab.LabError, match="normal completion"):
        sql._completion(console, exit_code, "fixed")


def test_command_is_fixed_with_bounded_output_and_private_environment(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(sql, "_trusted_runtime", lambda: None)
    process = SimpleNamespace(
        stdout=io.BytesIO(POSITIVE.encode()),
        returncode=0,
        poll=lambda: 0,
        wait=Mock(return_value=0),
        kill=Mock(),
    )
    spawn = Mock(return_value=process)
    monkeypatch.setattr(sql.subprocess, "Popen", spawn)
    console, result = sql._run_sqlmap(tmp_path, "vulnerable")
    arguments, options = spawn.call_args
    assert arguments[0] == [
        sql.PYTHON,
        sql.SQLMAP,
        "--url=" + sql.target_url("vulnerable"),
        *sql.SQLMAP_ARGUMENTS,
    ]
    assert options["shell"] is False and options["cwd"] == tmp_path
    assert options["env"] == {**lab.ENVIRONMENT, "HOME": str(tmp_path)}
    assert (console, result) == (POSITIVE, 0)
    assert capsys.readouterr().out == POSITIVE
    process.wait.assert_called_once_with(timeout=3)
    assert "--technique=B" in sql.SQLMAP_ARGUMENTS
    assert "--skip-waf" in sql.SQLMAP_ARGUMENTS
    assert "--skip-heuristics" in sql.SQLMAP_ARGUMENTS
    assert "--answers=exploit=N" in sql.SQLMAP_ARGUMENTS
    assert "--risk=1" in sql.SQLMAP_ARGUMENTS and "--level=1" in sql.SQLMAP_ARGUMENTS
    for prohibited in (
        "--dump",
        "--tables",
        "--dbs",
        "--os-shell",
        "--crawl",
        "--cookie",
        "--proxy",
    ):
        assert not any(argument.startswith(prohibited) for argument in sql.SQLMAP_ARGUMENTS)


def test_sql_preflight_outputs_one_json_object_after_service_stops(monkeypatch, capsys):
    stopped = []
    server = SimpleNamespace(audit=[{}] * 6, violation=False)

    @contextmanager
    def service():
        try:
            yield server
        finally:
            stopped.append(True)

    monkeypatch.setattr(sql, "sql_service", service)
    monkeypatch.setattr(sql, "verify_service", lambda: {"fixture_verified": True})
    assert sql.run({"namespace": "net:[222]"}) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["mode"] == "sqlmap-preflight" and result["status"] == "PASSED"
    assert result["probe_requests"] == 6 and result["lab_stopped"] and stopped == [True]
    assert result["scope"]["paths"] == ["/sql/vulnerable", "/sql/fixed"]


@pytest.mark.parametrize("failure", ["output", "runtime", "scope"])
def test_sqlmap_child_stops_on_bound_or_scope_failure(monkeypatch, tmp_path, failure):
    monkeypatch.setattr(sql, "_trusted_runtime", lambda: None)
    process = SimpleNamespace(stdout=io.BytesIO(b"X" * 10), returncode=None)
    process.poll = lambda: process.returncode

    def kill():
        process.returncode = -9

    process.kill = Mock(side_effect=kill)
    process.wait = Mock(return_value=-9)
    monkeypatch.setattr(sql.subprocess, "Popen", Mock(return_value=process))
    server = SimpleNamespace(violation=failure == "scope")
    if failure == "runtime":
        monkeypatch.setattr(sql.time, "monotonic", Mock(side_effect=[0, 121]))
    elif failure == "output":
        monkeypatch.setattr(sql, "OUTPUT_LIMIT", 5)
    with pytest.raises(lab.LabError):
        sql._run_sqlmap(tmp_path, "vulnerable", server)
    process.kill.assert_called_once()
    process.wait.assert_called_once_with(timeout=3)
    assert process.stdout.closed


def test_scan_envelope_is_not_published_when_completion_or_audit_fails(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    real_stat = sql.Path.stat
    monkeypatch.setattr(sql.os, "getuid", lambda: 1000, raising=False)

    def private_stat(path, *args, **kwargs):
        if path == tmp_path:
            return SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(sql.Path, "stat", private_stat)
    server = SimpleNamespace(audit_lock=threading.Lock(), audit=[], violation=False)
    monkeypatch.setattr(sql, "_run_sqlmap", lambda *args: ("partial console", 0))
    with pytest.raises(lab.LabError, match="normal completion"):
        sql.scan("fixed", server)
    assert not (tmp_path / sql.OUTPUT_NAME).exists()
    monkeypatch.setattr(sql, "_run_sqlmap", lambda *args: (NEGATIVE, 0))
    with pytest.raises(lab.LabError, match="request audit"):
        sql.scan("fixed", server)
    assert not (tmp_path / sql.OUTPUT_NAME).exists()


def test_sqlmap_modes_cannot_bypass_namespace_guard(monkeypatch, capsys):
    monkeypatch.setattr(
        lab, "verify_namespace", Mock(side_effect=lab.LabError("Host network refused"))
    )
    for mode in ("--sqlmap-preflight", "--sqlmap-vulnerable", "--sqlmap-fixed"):
        assert lab.main(["--outer-netns", "net:[111]", mode]) == 1
        assert json.loads(capsys.readouterr().out)["status"] == "FAILED"


def test_envelope_publication_is_atomic_exclusive_and_bounded(tmp_path, monkeypatch):
    envelope = {"format": "sqlmap-lab-envelope-v1", "console": "SYNTHETIC_TEST_ONLY"}
    sql._publish(tmp_path, envelope)
    original = (tmp_path / "sqlmap.json").read_bytes()
    assert json.loads(original) == envelope
    with pytest.raises(FileExistsError):
        sql._publish(tmp_path, {"console": "replacement"})
    assert (tmp_path / "sqlmap.json").read_bytes() == original
    assert not list(tmp_path.glob(".sqlmap-envelope-*"))
    monkeypatch.setattr(sql, "OUTPUT_LIMIT", 1)
    with pytest.raises(lab.LabError, match="size limit"):
        sql._publish(tmp_path, envelope)
