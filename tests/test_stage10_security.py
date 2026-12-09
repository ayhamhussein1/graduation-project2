"""Cross-route security regressions against isolated synthetic local records.

No scanner, subprocess, broker or network service is used by these tests.
"""

import socket
import subprocess
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import quote

import pytest
from flask_migrate import upgrade
from sqlalchemy import inspect, text
from werkzeug.security import generate_password_hash

from toolkit import create_app
from toolkit.contracts import Profile, TargetSpec
from toolkit.extensions import db
from toolkit.models import Account, Assessment, Report, Scan, Target

PROFILE = "synthetic-stage10-fixed"
PASSWORD = "TEST_ONLY-local-password-42"
TARGET = TargetSpec("network", "127.0.0.1", (18080,))


@pytest.fixture(autouse=True)
def forbid_external_execution(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail(
            "Security route tests must never launch a process, broker or network connection"
        )

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("toolkit.tasks.publish_scan", forbidden)


@pytest.fixture
def security_scope(app, monkeypatch):
    publisher = Mock()
    monkeypatch.setattr("toolkit.tasks.publish_scan", publisher)
    profile = Profile(
        PROFILE, "SYNTHETIC_STAGE10", "network", 5, max_output_bytes=4096, max_ports=1
    )
    app.config["TOOL_ADAPTERS"] = {
        PROFILE: SimpleNamespace(name="SYNTHETIC_STAGE10", profile=profile, targets=(TARGET,))
    }
    app.config["ALLOWED_TARGETS"] = [
        {"kind": "network", "address": TARGET.address, "ports": "18080"}
    ]
    with app.app_context():
        owner = db.session.scalar(db.select(Account))
        ids = []
        for name in ("primary", "other"):
            assessment = Assessment(
                created_by_id=owner.id,
                name=f"SYNTHETIC {name}",
                scope_description="Synthetic route checks; no scans or network.",
            )
            db.session.add(assessment)
            db.session.flush()
            target = Target(
                assessment_id=assessment.id,
                label="SYNTHETIC fixed service",
                kind="network",
                address=TARGET.address,
                ports=[18080],
            )
            db.session.add(target)
            db.session.flush()
            ids.append((assessment.id, target.id))
        scan = Scan(
            assessment_id=ids[0][0],
            target_id=ids[0][1],
            tool_name="SYNTHETIC_STAGE10",
            profile_name=PROFILE,
            status="completed",
            process_state="cleaned",
            target_snapshot={"kind": "network", "address": TARGET.address, "ports": [18080]},
            redacted_log="TEST_ONLY_PRIVATE_EXECUTION_RECORD",
        )
        db.session.add(scan)
        db.session.commit()
        return SimpleNamespace(
            app=app,
            assessment=ids[0][0],
            target=ids[0][1],
            other_assessment=ids[1][0],
            other_target=ids[1][1],
            scan=scan.id,
            publisher=publisher,
            profile=profile,
        )


def form(scope, client, csrf_token, **changes):
    data = {
        "csrf_token": csrf_token(client.get(f"/assessments/{scope.assessment}")),
        "target_id": str(scope.target),
        "profile_name": PROFILE,
        "request_key": str(uuid.uuid4()),
    }
    data.update(changes)
    return data


def login_client(client, csrf_token):
    response = client.post(
        "/login",
        data={
            "csrf_token": csrf_token(client.get("/login")),
            "username": "test_operator",
            "password": PASSWORD,
        },
    )
    assert response.status_code == 302


def test_signed_cookie_captured_before_logout_cannot_be_replayed(
    app, authenticated_client, csrf_token
):
    token = csrf_token(authenticated_client.get("/"))
    name = app.config["SESSION_COOKIE_NAME"]
    captured = authenticated_client.get_cookie(name).value
    assert authenticated_client.post("/logout", data={"csrf_token": token}).status_code == 302
    replay = app.test_client()
    replay.set_cookie(name, captured)
    response = replay.get("/history")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_new_login_revokes_old_cookie_without_allowing_it_to_logout_new_session(
    app, authenticated_client, csrf_token
):
    old_csrf = csrf_token(authenticated_client.get("/"))
    fresh = app.test_client()
    login_client(fresh, csrf_token)
    assert authenticated_client.post("/logout", data={"csrf_token": old_csrf}).status_code == 302
    assert authenticated_client.get("/").status_code == 302
    assert fresh.get("/").status_code == 200


def test_two_tabs_share_current_cookie_and_logout_revokes_both(
    app, authenticated_client, csrf_token
):
    token = csrf_token(authenticated_client.get("/"))
    other_tab = app.test_client()
    name = app.config["SESSION_COOKIE_NAME"]
    other_tab.set_cookie(name, authenticated_client.get_cookie(name).value)
    assert authenticated_client.get("/").status_code == other_tab.get("/history").status_code == 200
    assert authenticated_client.post("/logout", data={"csrf_token": token}).status_code == 302
    assert other_tab.get("/history").status_code == 302


def test_pre_authentication_csrf_token_cannot_mutate_after_login(app, client, csrf_token):
    old = csrf_token(client.get("/login"))
    login_client(client, csrf_token)
    response = client.post(
        "/assessments",
        data={
            "csrf_token": old,
            "name": "SYNTHETIC rejected",
            "scope_description": "Must not be created",
        },
    )
    assert response.status_code == 400 and b"CSRF" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Assessment)) == 0


@pytest.mark.parametrize("operation", ["scan", "cancel", "report"])
@pytest.mark.parametrize("identity", ["anonymous", "foreign_csrf"])
def test_new_mutation_routes_require_both_authenticated_session_and_its_csrf(
    security_scope, authenticated_client, csrf_token, operation, identity
):
    scope = security_scope
    anonymous = scope.app.test_client()
    alien_token = csrf_token(anonymous.get("/login"))
    client = anonymous if identity == "anonymous" else authenticated_client
    data = {"csrf_token": alien_token}
    if operation == "scan":
        path = f"/assessments/{scope.assessment}/scans"
        data.update(target_id=scope.target, profile_name=PROFILE, request_key=str(uuid.uuid4()))
    elif operation == "cancel":
        path = f"/scans/{scope.scan}/cancel"
    else:
        path = f"/assessments/{scope.assessment}/reports"
        data.update(scan_ids=scope.scan, report_format="pdf")
    assert client.post(path, data=data).status_code == (302 if identity == "anonymous" else 400)
    scope.publisher.assert_not_called()
    with scope.app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 1
        assert db.session.get(Scan, scope.scan).status == "completed"
        assert db.session.scalar(db.select(db.func.count()).select_from(Report)) == 0


@pytest.mark.parametrize("guard", ["origin", "fetch_site", "spoofed_proxy"])
def test_valid_csrf_does_not_bypass_local_browser_guards_on_scan_submission(
    security_scope, authenticated_client, csrf_token, guard
):
    data = form(security_scope, authenticated_client, csrf_token)
    kwargs = {
        "origin": {"headers": {"Origin": "http://localhost.attacker.invalid"}},
        "fetch_site": {"headers": {"Sec-Fetch-Site": "cross-site"}},
        "spoofed_proxy": {
            "headers": {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Host": "localhost"},
            "environ_overrides": {"REMOTE_ADDR": "192.0.2.10"},
        },
    }[guard]
    response = authenticated_client.post(
        f"/assessments/{security_scope.assessment}/scans", data=data, **kwargs
    )
    assert response.status_code == 403
    security_scope.publisher.assert_not_called()


def test_browser_supplied_execution_options_cannot_change_fixed_admission_snapshot(
    security_scope, authenticated_client, csrf_token
):
    from dataclasses import asdict

    scope = security_scope
    response = authenticated_client.post(
        f"/assessments/{scope.assessment}/scans",
        data=form(
            scope,
            authenticated_client,
            csrf_token,
            address="8.8.8.8",
            ports="1-65535",
            executable="SYNTHETIC_DO_NOT_EXECUTE",
            arguments="--all --threads 100",
            command="SYNTHETIC_DO_NOT_EXECUTE",
            timeout_seconds="99999",
            concurrency="99",
            output_path="../../SYNTHETIC_DO_NOT_WRITE",
            secret_values="TEST_ONLY_DO_NOT_STORE",
        ),
    )
    assert response.status_code == 202
    scope.publisher.assert_called_once()
    with scope.app.app_context():
        scan = db.session.get(Scan, response.json["id"])
        assert scan.profile_snapshot == asdict(scope.profile)
        assert scan.target_snapshot == {
            "kind": "network",
            "address": TARGET.address,
            "ports": [18080],
            "path": "",
        }
        assert scan.result is None and scan.redacted_log == ""
        assert "DO_NOT" not in str(scan.profile_snapshot) + str(scan.target_snapshot)


def test_distinct_tab_submissions_busy_then_cancelled_key_cannot_republish(
    security_scope, authenticated_client, csrf_token
):
    scope = security_scope
    path = f"/assessments/{scope.assessment}/scans"
    first, second = (
        form(scope, authenticated_client, csrf_token),
        form(scope, authenticated_client, csrf_token),
    )
    admitted = authenticated_client.post(path, data=first)
    assert admitted.status_code == 202
    assert authenticated_client.post(path, data=second).status_code == 409
    cancelled = authenticated_client.post(
        f"/scans/{admitted.json['id']}/cancel", data={"csrf_token": first["csrf_token"]}
    )
    assert cancelled.status_code == 303
    replay = authenticated_client.post(path, data=first)
    assert replay.status_code == 202 and replay.json["id"] == admitted.json["id"]
    assert replay.json["status"] == "cancelled"
    scope.publisher.assert_called_once()
    assert authenticated_client.post(path, data=second).status_code == 202
    assert scope.publisher.call_count == 2


def test_submission_identity_cannot_be_reused_in_another_assessment(
    security_scope, authenticated_client, csrf_token
):
    scope = security_scope
    data = form(scope, authenticated_client, csrf_token)
    assert (
        authenticated_client.post(f"/assessments/{scope.assessment}/scans", data=data).status_code
        == 202
    )
    altered = {**data, "target_id": scope.other_target}
    response = authenticated_client.post(
        f"/assessments/{scope.other_assessment}/scans", data=altered
    )
    assert response.status_code == 400
    scope.publisher.assert_called_once()
    with scope.app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 2


@pytest.mark.parametrize("separators", ["forward", "encoded_forward", "encoded_backslash"])
def test_static_routes_cannot_read_private_instance_files(app, authenticated_client, separators):
    import os

    secret = Path(app.instance_path) / "SYNTHETIC_PRIVATE.txt"
    secret.write_text("TEST_ONLY_PRIVATE_STORAGE_CANARY", encoding="utf-8")
    relative = os.path.relpath(secret, app.static_folder).replace("\\", "/")
    if separators == "encoded_forward":
        relative = quote(relative, safe="")
    elif separators == "encoded_backslash":
        relative = quote(relative.replace("/", "\\"), safe="")
    response = authenticated_client.get("/static/" + relative)
    assert response.status_code == 404
    assert b"TEST_ONLY_PRIVATE_STORAGE_CANARY" not in response.data


def test_upgrade_preserves_existing_account_and_rejects_pre_migration_session(
    app_config, csrf_token
):
    application = create_app(app_config)
    stamp = "2026-09-28T00:00:00+00:00"
    password_hash = generate_password_hash(PASSWORD)
    try:
        with application.app_context():
            upgrade(revision="0004")
            db.session.execute(
                text(
                    "INSERT INTO accounts (id, username, password_hash, failed_logins, created_at) "
                    "VALUES (1, 'test_operator', :hash, 2, :stamp)"
                ),
                {"hash": password_hash, "stamp": stamp},
            )
            db.session.execute(
                text(
                    "INSERT INTO assessments "
                    "(created_by_id, name, scope_description, created_at, updated_at) "
                    "VALUES (1, 'SYNTHETIC preserved', 'Offline only', :stamp, :stamp)"
                ),
                {"stamp": stamp},
            )
            db.session.commit()
            before = dict(db.session.execute(text("SELECT * FROM accounts")).mappings().one())
            assert "session_version" not in before
            upgrade()
            after = dict(db.session.execute(text("SELECT * FROM accounts")).mappings().one())
            assert after == {**before, "session_version": 0}
            assert db.session.scalar(db.select(db.func.count()).select_from(Assessment)) == 1
            assert "session_version" in {
                item["name"] for item in inspect(db.engine).get_columns("accounts")
            }
        serializer = application.session_interface.get_signing_serializer(application)
        legacy_cookie = serializer.dumps(
            {"account_id": 1, "username": "test_operator", "_permanent": True}
        )
        client = application.test_client()
        client.set_cookie(application.config["SESSION_COOKIE_NAME"], legacy_cookie)
        assert client.get("/assessments").status_code == 302
        login_client(client, csrf_token)
        assert client.get("/assessments").status_code == 200
        with application.app_context():
            assert db.session.get(Account, 1).session_version == 1
    finally:
        with application.app_context():
            db.session.remove()
            db.engine.dispose()
