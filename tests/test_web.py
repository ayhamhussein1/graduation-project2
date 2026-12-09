"""Actual HTTP/CLI stage-2 checks against temporary migrated SQLite databases."""

import json
import socket
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner
from flask_migrate import upgrade
from itsdangerous import TimestampSigner
from werkzeug.security import check_password_hash

import toolkit
from toolkit import create_app
from toolkit.__main__ import cli
from toolkit.extensions import db
from toolkit.models import Account, Assessment, Scan, Target

TEST_USERNAME = "test_operator"
TEST_PASSWORD = "TEST_ONLY-local-password-42"
APPROVED_SYNTHETIC_SERVICE = {"kind": "network", "address": "192.168.56.10", "ports": "8080"}


def create_assessment(client, csrf_token, **changes):
    data = {
        "name": "Synthetic acceptance assessment",
        "description": "HTTP persistence test only; no scans are performed.",
        "scope_description": "Synthetic exact service; no network access authorized by this test.",
        "csrf_token": csrf_token(client.get("/assessments")),
    }
    data.update(changes)
    return client.post("/assessments", data=data)


def target_form(client, csrf_token, path):
    return {
        "label": "Synthetic test service",
        **APPROVED_SYNTHETIC_SERVICE,
        "csrf_token": csrf_token(client.get(path)),
    }


@pytest.mark.parametrize("path", ["/", "/assessments", "/assessments/1", "/environment"])
def test_pages_require_login(client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_login_resets_session_and_logout_revokes_access(client, login, csrf_token):
    with client.session_transaction() as session:
        session["prior_session_canary"] = "must disappear"
    response = login()
    assert response.status_code == 302
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert "Expires=" in cookie
    with client.session_transaction() as session:
        assert session["username"] == TEST_USERNAME
        assert session["account_id"]
        assert session["_permanent"] is True
        assert "prior_session_canary" not in session
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    response = client.post("/logout", data={"csrf_token": csrf_token(dashboard)})
    assert response.status_code == 302
    assert client.get("/").headers["Location"].endswith("/login")
    with client.session_transaction() as session:
        assert "account_id" not in session


def test_bad_credentials_lock_account_then_expire(app, client, login):
    for _ in range(5):
        response = login(password="TEST_ONLY-incorrect-password")
        assert response.status_code == 401
        assert b"Invalid local account credentials" in response.data
    assert login().status_code == 429
    assert client.get("/").status_code == 302
    with app.app_context():
        account = db.session.scalar(db.select(Account))
        assert account.locked_until
        account.locked_until = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        db.session.commit()
    assert login().status_code == 302
    with app.app_context():
        account = db.session.scalar(db.select(Account))
        assert account.failed_logins == 0
        assert account.locked_until is None


@pytest.mark.parametrize("mode", ["tampered", "expired"])
def test_tampered_or_expired_session_requires_login(app, authenticated_client, monkeypatch, mode):
    name = app.config["SESSION_COOKIE_NAME"]
    if mode == "tampered":
        cookie = authenticated_client.get_cookie(name)
        value = cookie.value + "tampered"
    else:
        with authenticated_client.session_transaction() as session:
            payload = dict(session)
        expired_at = int(datetime.now(UTC).timestamp()) - 7201
        with monkeypatch.context() as temporary:
            temporary.setattr(TimestampSigner, "get_timestamp", lambda self: expired_at)
            serializer = app.session_interface.get_signing_serializer(app)
            value = serializer.dumps(payload)
    authenticated_client.set_cookie(name, value)
    response = authenticated_client.get("/")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


@pytest.mark.parametrize("credential", ["username", "password"])
def test_wrong_credential_does_not_authenticate(client, login, credential):
    assert login(**{credential: "TEST_ONLY-incorrect-credential"}).status_code == 401
    assert client.get("/").status_code == 302


@pytest.mark.parametrize("token", [None, "forged-token"])
@pytest.mark.parametrize("route", ["login", "assessment", "target", "logout"])
def test_mutations_require_csrf(app, client, login, csrf_token, route, token):
    if route == "login":
        path = "/login"
        data = {"username": TEST_USERNAME, "password": TEST_PASSWORD}
    else:
        assert login().status_code == 302
        if route == "assessment":
            path = "/assessments"
            data = {"name": "Untrusted mutation", "scope_description": "Synthetic scope"}
        elif route == "target":
            assessment_path = create_assessment(client, csrf_token).headers["Location"]
            app.config["ALLOWED_TARGETS"] = [APPROVED_SYNTHETIC_SERVICE]
            path = f"{assessment_path}/targets"
            data = {"label": "Untrusted target mutation", **APPROVED_SYNTHETIC_SERVICE}
        else:
            path, data = "/logout", {}
    if token is not None:
        data["csrf_token"] = token
    response = client.post(path, data=data)
    assert response.status_code == 400
    assert b"CSRF" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Target)) == 0
        assessment_count = db.session.scalar(db.select(db.func.count()).select_from(Assessment))
        assert assessment_count == (1 if route == "target" else 0)
    if route == "logout":
        assert client.get("/").status_code == 200


@pytest.mark.parametrize("path", ["/login", "/does-not-exist"])
def test_untrusted_host_is_rejected_even_for_unknown_route(client, path):
    assert client.get(path, headers={"Host": "attacker.invalid"}).status_code == 400


@pytest.mark.parametrize("remote", ["192.168.56.1", "8.8.8.8"])
def test_nonlocal_browser_access_is_rejected(client, remote):
    response = client.get("/login", environ_overrides={"REMOTE_ADDR": remote})
    assert response.status_code == 403


def test_web_server_refuses_root_even_in_test_mode(client, monkeypatch):
    monkeypatch.setattr(toolkit.os, "geteuid", lambda: 0, raising=False)
    response = client.get("/login")
    assert response.status_code == 503
    assert b"unprivileged user" in response.data


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://attacker.invalid"},
        {
            "Origin": "null",
            "Sec-Fetch-Site": "same-origin",
            "Referer": "http://localhost/login",
        },
        {"Origin": "http://localhost.attacker.invalid"},
        {"Origin": "http://localhost:5001", "Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "cross-site"},
    ],
)
def test_cross_site_mutations_are_rejected(client, csrf_token, headers):
    token = csrf_token(client.get("/login"))
    response = client.post(
        "/login",
        data={"username": TEST_USERNAME, "password": TEST_PASSWORD, "csrf_token": token},
        headers=headers,
    )
    assert response.status_code == 403


@pytest.mark.parametrize("origin", ["http://localhost", "http://127.0.0.1:5000"])
def test_same_origin_login_works_and_security_headers_are_present(client, csrf_token, origin):
    login_page = client.get("/login", base_url=origin)
    # This response governs the browser's form POST Origin serialization:
    # https://fetch.spec.whatwg.org/#append-a-request-origin-header
    assert login_page.headers["Referrer-Policy"] == "same-origin"
    response = client.post(
        "/login",
        base_url=origin,
        data={
            "username": TEST_USERNAME,
            "password": TEST_PASSWORD,
            "csrf_token": csrf_token(login_page),
        },
        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
    )
    assert response.status_code == 302
    assert client.get("/", base_url=origin).status_code == 200
    pages = (response, client.get("/", base_url=origin), client.get("/missing", base_url=origin))
    for page in pages:
        assert page.headers["X-Content-Type-Options"] == "nosniff"
        assert page.headers["Referrer-Policy"] == "same-origin"
        assert page.headers["Cache-Control"] == "no-store"
        policy = page.headers["Content-Security-Policy"]
        assert "frame-ancestors 'none'" in policy
        assert "form-action 'self'" in policy
        assert "object-src 'none'" in policy
        assert "unsafe-inline" not in policy


@pytest.mark.parametrize("token", [None, "TEST_ONLY_FORGED_CSRF"])
def test_same_origin_form_still_requires_valid_csrf(client, token):
    client.get("/login")
    data = {"username": TEST_USERNAME, "password": TEST_PASSWORD}
    if token is not None:
        data["csrf_token"] = token
    response = client.post(
        "/login",
        data=data,
        headers={"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"},
    )
    assert response.status_code == 400
    assert b"CSRF" in response.data
    assert client.get("/").status_code == 302


def test_empty_dashboard_contains_no_invented_scan_results(app, authenticated_client):
    response = authenticated_client.get("/")
    assert response.status_code == 200
    text = response.get_data(as_text=True).lower()
    assert "your first assessment starts here" in text
    assert "no scan" in text or "not tested" in text
    with app.app_context():
        for model in (Assessment, Target, Scan):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0
    assert b"CVE-" not in response.data


def test_environment_and_doctor_are_read_only(authenticated_client, monkeypatch):
    def forbidden_execution(*args, **kwargs):
        pytest.fail("Environment diagnosis must not launch executables or probe the network.")

    monkeypatch.setattr(subprocess, "Popen", forbidden_execution)
    monkeypatch.setattr(subprocess, "run", forbidden_execution)
    monkeypatch.setattr(socket, "create_connection", forbidden_execution)
    monkeypatch.setattr(
        "toolkit.views.diagnose",
        lambda: {
            "python": "TEST_ONLY_RUNTIME",
            "platform": "Synthetic test platform",
            "packages": {"Flask": "TEST_ONLY_VERSION"},
            "instance_path": "/private/TEST_ONLY_PATH_CANARY",
            "secret_key": "TEST_ONLY_SECRET_CANARY",
            "tools": {
                "nmap": {
                    "available": True,
                    "version": "Not verified (no executable invoked)",
                    "path": "/private/TEST_ONLY_EXECUTABLE_CANARY",
                },
                "nikto": {"available": False, "version": "Not verified"},
            },
        },
    )
    response = authenticated_client.get("/environment")
    assert response.status_code == 200
    assert b"No scans performed" in response.data
    assert b"allowlist is empty" in response.data
    assert b"Not verified (no executable invoked)" in response.data
    assert b"Found" in response.data and b"Unavailable" in response.data
    assert b"TEST_ONLY_RUNTIME" in response.data
    assert b"TEST_ONLY_VERSION" in response.data
    for canary in (
        b"TEST_ONLY_PATH_CANARY",
        b"TEST_ONLY_SECRET_CANARY",
        b"TEST_ONLY_EXECUTABLE_CANARY",
    ):
        assert canary not in response.data
    result = CliRunner().invoke(cli, ["doctor"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert set(data["tools"]) == {"nmap", "nikto", "sqlmap", "hydra", "redis-server"}
    assert all("Not verified" in entry["version"] for entry in data["tools"].values())


def test_assessment_persists_and_html_escapes_user_text(app, authenticated_client, csrf_token):
    payload = '<script>alert("TEST_ONLY_XSS")</script>'
    response = create_assessment(
        authenticated_client,
        csrf_token,
        name=payload,
        description=payload,
        scope_description=payload,
    )
    assert response.status_code == 302
    for path in (response.headers["Location"], "/assessments", "/"):
        page = authenticated_client.get(path)
        assert page.status_code == 200
        assert payload.encode() not in page.data
        assert b"&lt;script&gt;" in page.data
    with app.app_context():
        item = db.session.scalar(db.select(Assessment))
        assert item.name == payload
        assert item.description == payload
        assert item.scope_description == payload


@pytest.mark.parametrize(
    "changes",
    [
        {"name": ""},
        {"name": " "},
        {"name": "n" * 121},
        {"scope_description": ""},
        {"scope_description": "s" * 2001},
        {"description": "d" * 2001},
        {"name": "bad\x00name"},
    ],
)
def test_invalid_assessment_is_not_saved(app, authenticated_client, csrf_token, changes):
    assert create_assessment(authenticated_client, csrf_token, **changes).status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Assessment)) == 0


def test_allowlist_is_empty_and_private_address_is_not_authorization(
    app, authenticated_client, csrf_token
):
    path = create_assessment(authenticated_client, csrf_token).headers["Location"]
    assert app.config["ALLOWED_TARGETS"] == []
    response = authenticated_client.post(
        f"{path}/targets", data=target_form(authenticated_client, csrf_token, path)
    )
    assert response.status_code == 400
    assert b"operator-approved allowlist" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Target)) == 0


def test_exact_approved_target_saved_once_without_scan(app, authenticated_client, csrf_token):
    app.config["ALLOWED_TARGETS"] = [APPROVED_SYNTHETIC_SERVICE]
    path = create_assessment(authenticated_client, csrf_token).headers["Location"]
    data = target_form(authenticated_client, csrf_token, path)
    response = authenticated_client.post(f"{path}/targets", data=data)
    assert response.status_code == 302
    page = authenticated_client.get(path)
    assert b"192.168.56.10" in page.data
    assert b"No scan was started" in page.data
    data["csrf_token"] = csrf_token(page)
    assert authenticated_client.post(f"{path}/targets", data=data).status_code == 400
    with app.app_context():
        item = db.session.scalar(db.select(Target))
        assert item.address == APPROVED_SYNTHETIC_SERVICE["address"]
        assert item.ports == [8080]
        assert db.session.scalar(db.select(db.func.count()).select_from(Target)) == 1
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 0


@pytest.mark.parametrize(
    "changes",
    [
        {"ports": "22"},
        {"address": "192.168.56.11"},
        {"address": "8.8.8.8"},
        {"address": "-oN injected"},
        {"ports": "8080;whoami"},
        {"kind": "unrestricted"},
        {"label": "t" * 121},
    ],
)
def test_unapproved_or_invalid_target_is_rejected(app, authenticated_client, csrf_token, changes):
    app.config["ALLOWED_TARGETS"] = [APPROVED_SYNTHETIC_SERVICE]
    path = create_assessment(authenticated_client, csrf_token).headers["Location"]
    data = target_form(authenticated_client, csrf_token, path)
    data.update(changes)
    assert authenticated_client.post(f"{path}/targets", data=data).status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Target)) == 0


def test_target_label_escaped_and_revoked_target_shows_unapproved(
    app, authenticated_client, csrf_token
):
    app.config["ALLOWED_TARGETS"] = [APPROVED_SYNTHETIC_SERVICE]
    path = create_assessment(authenticated_client, csrf_token).headers["Location"]
    data = target_form(authenticated_client, csrf_token, path)
    data["label"] = '<img src=x onerror="alert(1)">'
    assert authenticated_client.post(f"{path}/targets", data=data).status_code == 302
    page = authenticated_client.get(path)
    assert data["label"].encode() not in page.data
    assert b"&lt;img" in page.data
    app.config["ALLOWED_TARGETS"] = []
    page = authenticated_client.get(path)
    assert b"not approved" in page.data.lower() or b"revoked" in page.data.lower()


def test_assessment_target_history_survives_a_new_app(
    app, app_config, authenticated_client, csrf_token
):
    app.config["ALLOWED_TARGETS"] = [APPROVED_SYNTHETIC_SERVICE]
    path = create_assessment(authenticated_client, csrf_token).headers["Location"]
    assert (
        authenticated_client.post(
            f"{path}/targets", data=target_form(authenticated_client, csrf_token, path)
        ).status_code
        == 302
    )
    restarted = create_app(app_config)
    client = restarted.test_client()
    assert (
        client.post(
            "/login",
            data={
                "username": TEST_USERNAME,
                "password": TEST_PASSWORD,
                "csrf_token": csrf_token(client.get("/login")),
            },
        ).status_code
        == 302
    )
    assert b"Synthetic acceptance assessment" in client.get("/assessments").data
    assert b"192.168.56.10" in client.get(path).data
    with restarted.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.mark.parametrize(
    "path",
    [
        "/download?path=instance/config.json",
        "/reports/download?path=../../instance/config.json",
        "/static/../../instance/private-canary.txt",
        "/static/%2e%2e/%2e%2e/instance/private-canary.txt",
        "/instance/private-canary.txt",
    ],
)
def test_arbitrary_paths_cannot_download_private_instance_data(app, authenticated_client, path):
    secret = "TEST_ONLY_PRIVATE_FILE_CANARY"
    (Path(app.instance_path) / "private-canary.txt").write_text(secret, encoding="utf-8")
    response = authenticated_client.get(path)
    assert response.status_code == 404
    assert secret.encode() not in response.data


def test_absent_setup_has_no_default_account_or_password(app_config, csrf_token):
    app_config.pop("SECRET_KEY")
    application = create_app(app_config)
    assert application.config["SECRET_KEY"] is None
    assert application.test_client().get("/login").status_code == 503
    app_config["SECRET_KEY"] = "TEST_ONLY_" + "b" * 64
    application = create_app(app_config)
    with application.app_context():
        upgrade()
        assert db.session.scalar(db.select(db.func.count()).select_from(Account)) == 0
    client = application.test_client()
    response = client.post(
        "/login",
        data={
            "username": "admin",
            "password": "admin",
            "csrf_token": csrf_token(client.get("/login")),
        },
    )
    assert response.status_code == 401
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


def test_setup_creates_private_configuration_hash_and_preserves_existing_account(
    tmp_path, monkeypatch
):
    directory = tmp_path / "explicit-setup"
    monkeypatch.setenv("TOOLKIT_INSTANCE_PATH", str(directory))
    runner = CliRunner()
    result = runner.invoke(cli, ["setup", "--username", TEST_USERNAME, "--password", TEST_PASSWORD])
    assert result.exit_code == 0, result.output
    assert TEST_PASSWORD not in result.output
    config_bytes = (directory / "config.json").read_bytes()
    config = json.loads(config_bytes)
    assert len(config["secret_key"]) >= 32
    assert config["allowed_targets"] == []
    assert TEST_PASSWORD.encode() not in config_bytes
    application = create_app()
    with application.app_context():
        account = db.session.scalar(db.select(Account))
        original_hash = account.password_hash
        assert account.username == TEST_USERNAME
        assert original_hash != TEST_PASSWORD
        assert check_password_hash(original_hash, TEST_PASSWORD)
        db.session.remove()
        db.engine.dispose()
    rejected = runner.invoke(
        cli,
        ["setup", "--username", "replacement", "--password", "TEST_ONLY-replacement-password"],
    )
    assert rejected.exit_code != 0
    assert "will not replace" in rejected.output
    assert (directory / "config.json").read_bytes() == config_bytes
    with application.app_context():
        account = db.session.scalar(db.select(Account))
        assert account.username == TEST_USERNAME
        assert account.password_hash == original_hash
        assert db.session.scalar(db.select(db.func.count()).select_from(Account)) == 1
        db.session.remove()
        db.engine.dispose()


def test_setup_rejects_short_password_before_writing_instance(tmp_path, monkeypatch):
    directory = tmp_path / "invalid-setup"
    monkeypatch.setenv("TOOLKIT_INSTANCE_PATH", str(directory))
    result = CliRunner().invoke(cli, ["setup", "--username", "operator", "--password", "short"])
    assert result.exit_code != 0
    assert not directory.exists()
