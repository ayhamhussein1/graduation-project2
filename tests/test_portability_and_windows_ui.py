"""Portability and Windows local UI preview tests.

Verifies:
1. No hardcoded /home/mks paths remain in runtime/config/sync Python helpers.
2. scripts/local_runtime.py and toolkit/config.py resolve paths dynamically for any username.
3. scripts/sync_kali.py resolves remote deployment base dynamically relative to $HOME or env var.
4. run_windows_ui.py boots Flask + SQLite on Windows without Redis/Celery/unshare, uses no
   hardcoded default password, and serves Login, Dashboard, Assessments, History, Results,
   Scan Detail, Reports, and Environment cleanly.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import run_windows_ui
from scripts import local_runtime as runtime
from scripts import sync_kali
from toolkit.config import PROJECT_ROOT, instance_directory


def test_no_hardcoded_mks_paths_in_python_source():
    root = Path(__file__).resolve().parent.parent
    checked = [
        *(root / "toolkit").rglob("*.py"),
        *(root / "scripts").rglob("*.py"),
        root / "run_windows_ui.py",
    ]
    offenders = [
        str(path.relative_to(root))
        for path in checked
        if "/home/mks" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_config_instance_directory_uses_project_root_and_env(monkeypatch, tmp_path):
    monkeypatch.delenv("TOOLKIT_INSTANCE_PATH", raising=False)
    assert instance_directory() == (PROJECT_ROOT / "instance").resolve()

    custom = tmp_path / "custom-instance"
    monkeypatch.setenv("TOOLKIT_INSTANCE_PATH", str(custom))
    assert instance_directory() == custom.resolve()

    override = tmp_path / "test-config-instance"
    assert instance_directory({"INSTANCE_PATH": str(override)}) == override.resolve()


@pytest.mark.parametrize("username", ["kali", "alice", "student_01"])
def test_local_runtime_paths_work_under_any_linux_username(monkeypatch, tmp_path, username):
    user_base = (tmp_path / "home" / username / "penetration-testing-toolkit").resolve()
    release_source = user_base / "releases" / "20261206T000000000000Z-deadbeef"
    venv_dir = user_base / ".venv"
    python_bin = venv_dir / "bin" / "python"
    release_source.mkdir(parents=True)
    python_bin.parent.mkdir(parents=True)

    monkeypatch.setattr(runtime.sys, "platform", "linux")
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(runtime.sys, "prefix", str(venv_dir))
    monkeypatch.setattr(runtime.sys, "base_prefix", "/usr")
    monkeypatch.setattr(runtime.sys, "executable", str(python_bin))
    monkeypatch.setattr(runtime, "__file__", str(release_source / "scripts" / "local_runtime.py"))
    monkeypatch.delenv("TOOLKIT_BASE_DIR", raising=False)
    monkeypatch.delenv("TOOLKIT_INSTANCE_PATH", raising=False)
    monkeypatch.delenv("TOOLKIT_RUNTIME_DIR", raising=False)

    resolved = runtime.paths()
    assert resolved.base == user_base
    assert resolved.source == release_source
    assert resolved.instance == user_base / "instance"
    assert resolved.directory == user_base / "local-runtime"
    assert resolved.python == python_bin.absolute()


def test_local_runtime_paths_support_env_overrides_and_direct_checkout(monkeypatch, tmp_path):
    checkout = (tmp_path / "any_user" / "toolkit-repo").resolve()
    venv_dir = checkout / "venv"
    python_bin = venv_dir / "bin" / "python"
    custom_instance = (tmp_path / "custom_instance").resolve()
    custom_runtime = (tmp_path / "custom_runtime").resolve()
    checkout.mkdir(parents=True)
    python_bin.parent.mkdir(parents=True)

    monkeypatch.setattr(runtime.sys, "platform", "linux")
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 1001, raising=False)
    monkeypatch.setattr(runtime.sys, "prefix", str(venv_dir))
    monkeypatch.setattr(runtime.sys, "base_prefix", "/usr")
    monkeypatch.setattr(runtime.sys, "executable", str(python_bin))
    monkeypatch.setattr(runtime, "__file__", str(checkout / "scripts" / "local_runtime.py"))
    monkeypatch.setenv("TOOLKIT_BASE_DIR", str(checkout))
    monkeypatch.setenv("TOOLKIT_INSTANCE_PATH", str(custom_instance))
    monkeypatch.setenv("TOOLKIT_RUNTIME_DIR", str(custom_runtime))

    resolved = runtime.paths()
    assert resolved.base == checkout
    assert resolved.source == checkout
    assert resolved.instance == custom_instance
    assert resolved.directory == custom_runtime


def test_sync_kali_remote_base_is_dynamic_and_rejects_traversal(monkeypatch):
    monkeypatch.delenv("TOOLKIT_KALI_BASE", raising=False)
    assert sync_kali.remote_base_path() == "penetration-testing-toolkit"

    monkeypatch.setenv("TOOLKIT_KALI_BASE", "/home/kali/custom-toolkit")
    assert sync_kali.remote_base_path() == "/home/kali/custom-toolkit"

    assert sync_kali.remote_base_path("my-toolkit") == "my-toolkit"

    with pytest.raises(RuntimeError, match="Invalid remote deployment base"):
        sync_kali.remote_base_path("../escape")

    assert "/home/mks" not in sync_kali.REMOTE_PREPARE
    assert "/home/mks" not in sync_kali.REMOTE_VERIFY_AND_ACTIVATE


def test_windows_ui_preview_initializes_and_renders_core_screens(tmp_path, csrf_token):
    preview_dir = tmp_path / "win-preview"
    app, username, password, note_path, seeded = run_windows_ui.prepare_preview_app(
        preview_dir,
        seed_synthetic=True,
    )
    try:
        assert username == run_windows_ui.DEFAULT_USERNAME
        assert password is not None and 12 <= len(password) <= 256
        assert note_path.is_file()
        assert seeded is True
        assert app.config["BUILTIN_LAB"] is None
        assert app.config["TOOL_ADAPTERS"] == {}
        assert app.config["ALLOWED_TARGETS"] == []
        assert app.config["TEMPLATES_AUTO_RELOAD"] is True

        # Second call preserves existing account and existing synthetic records.
        app2, username2, password2, _, seeded2 = run_windows_ui.prepare_preview_app(
            preview_dir,
            seed_synthetic=True,
        )
        try:
            assert username2 == username
            assert password2 is None
            assert seeded2 is False
        finally:
            with app2.app_context():
                from toolkit.extensions import db

                db.session.remove()
                db.engine.dispose()

        client = app.test_client()
        logo_asset = client.get("/static/logo.png")
        assert logo_asset.status_code == 200
        assert logo_asset.mimetype == "image/png"

        login_page = client.get("/login")
        assert login_page.status_code == 200
        assert b"Sign in" in login_page.data
        assert b'class="brand-logo"' in login_page.data
        assert b'class="login-logo"' in login_page.data
        assert b'alt="Penetration Testing Toolkit"' in login_page.data
        assert b"/static/logo.png" in login_page.data

        token = csrf_token(login_page)
        logged_in = client.post(
            "/login",
            data={"username": username, "password": password, "csrf_token": token},
        )
        assert logged_in.status_code == 302

        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert b"SYNTHETIC UI PREVIEW" in dashboard.data
        assert b'class="brand-logo"' in dashboard.data

        assessments = client.get("/assessments")
        assert assessments.status_code == 200
        assert b"SYNTHETIC UI PREVIEW" in assessments.data

        assessment_page = client.get("/assessments/1")
        assert assessment_page.status_code == 200
        assert b"Synthetic Loopback Web Fixture" in assessment_page.data

        history = client.get("/history")
        assert history.status_code == 200
        assert b"3 recorded executions" in history.data

        results = client.get("/assessments/1/results")
        assert results.status_code == 200
        assert b"Synthetic test evidence" in results.data
        assert b"Missing X-Content-Type-Options header" in results.data
        assert b"Execution and evidence limitations" in results.data

        scan_detail = client.get("/scans/2")
        assert scan_detail.status_code == 200

        reports = client.get("/assessments/1/reports")
        assert reports.status_code == 200

        env_page = client.get("/environment")
        assert env_page.status_code == 200
    finally:
        with app.app_context():
            from toolkit.extensions import db

            db.session.remove()
            db.engine.dispose()


def test_windows_ui_preview_refuses_non_loopback_host(capsys):
    code = run_windows_ui.main(["--host", "0.0.0.0", "--init-only"])
    assert code == 2
    assert "loopback" in capsys.readouterr().err.lower()
