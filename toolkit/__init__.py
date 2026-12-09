"""Authorized-laboratory toolkit application factory. Imports never execute scans."""

import os
from datetime import timedelta
from pathlib import Path

from flask import Flask, Response, abort, render_template, request
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import HTTPException, SecurityError

from toolkit.config import instance_directory, load_config

csrf = CSRFProtect()


def create_app(test_config=None):
    from toolkit.extensions import db, migrate

    directory = instance_directory(test_config)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    local = load_config(directory)
    app = Flask(__name__, instance_path=str(directory))
    app.config.from_mapping(
        SECRET_KEY=local.get("secret_key"),
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{(directory / 'toolkit.sqlite').as_posix()}",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SQLALCHEMY_ENGINE_OPTIONS={"connect_args": {"timeout": 10}},
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
        ALLOWED_TARGETS=local.get("allowed_targets", []),
        SESSION_COOKIE_NAME="toolkit_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=False,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        MAX_CONTENT_LENGTH=16_384,
        MAX_FORM_MEMORY_SIZE=16_384,
        BROKER_URL=os.environ.get("TOOLKIT_BROKER_URL", "redis://127.0.0.1:6379/0"),
        TOOL_ADAPTERS={},
        BUILTIN_LAB=local.get("builtin_lab"),
        ADAPTER_ERRORS={},
    )
    if test_config:
        app.config.update(test_config)
    if app.config["BUILTIN_LAB"] in {
        "nmap-loopback-v1",
        "nmap-nikto-loopback-v1",
        "web-sql-loopback-v1",
        "four-tool-loopback-v1",
    }:
        from toolkit.adapters.nmap import NmapAdapter

        try:
            app.config["TOOL_ADAPTERS"]["nmap-connect"] = NmapAdapter()
        except (ValueError, OSError, RuntimeError):
            app.config["ADAPTER_ERRORS"]["nmap-connect"] = (
                "Nmap laboratory profile is unavailable. Verify Linux, Nmap and isolation tools."
            )
    if app.config["BUILTIN_LAB"] in {
        "nmap-nikto-loopback-v1", "web-sql-loopback-v1", "four-tool-loopback-v1"
    }:
        from toolkit.adapters.nikto import NiktoAdapter

        try:
            app.config["TOOL_ADAPTERS"]["nikto-web"] = NiktoAdapter()
        except (ValueError, OSError, RuntimeError):
            app.config["ADAPTER_ERRORS"]["nikto-web"] = (
                "Nikto laboratory profile is unavailable. Verify Linux, Nikto and isolation tools."
            )
    if app.config["BUILTIN_LAB"] in {"web-sql-loopback-v1", "four-tool-loopback-v1"}:
        from toolkit.adapters.sqlmap import SQLMapAdapter

        try:
            app.config["TOOL_ADAPTERS"]["sqlmap-get"] = SQLMapAdapter()
        except (ValueError, OSError, RuntimeError):
            app.config["ADAPTER_ERRORS"]["sqlmap-get"] = (
                "SQLMap laboratory profile is unavailable. "
                "Verify Linux, SQLMap and isolation tools."
            )
    if app.config["BUILTIN_LAB"] == "four-tool-loopback-v1":
        from toolkit.adapters.hydra import HydraAdapter

        try:
            app.config["TOOL_ADAPTERS"]["hydra-ssh"] = HydraAdapter()
        except (ValueError, OSError, RuntimeError):
            app.config["ADAPTER_ERRORS"]["hydra-ssh"] = (
                "Hydra laboratory profile is unavailable. "
                "Verify Linux, Hydra, system Paramiko and isolation tools."
            )

    @app.before_request
    def local_request_guard():
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            abort(503, description="Run the web application as an unprivileged user.")
        # Access request.host so TRUSTED_HOSTS is evaluated even for a 404 route.
        host = request.host
        if request.remote_addr not in {"127.0.0.1", "::1"}:
            abort(403, description="Only local browser access is allowed.")
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("Origin")
            if origin is not None and origin != f"{request.scheme}://{host}":
                abort(403, description="Request origin does not match the local application.")
            if request.headers.get("Sec-Fetch-Site") == "cross-site":
                abort(403, description="Cross-site changes are not allowed.")
        if not app.config.get("SECRET_KEY"):
            abort(503, description="Initial setup is required. Run python -m toolkit setup.")

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        # Fetch serializes non-CORS form POST origins as null under no-referrer.
        # Preserve same-origin forms without disclosing referrers to other origins.
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(SecurityError)
    def invalid_host(error):
        # Host rejection happens before Flask can build a URL adapter. The normal
        # error template uses url_for, so return a fixed, independent error here.
        return Response("Invalid local application Host header.", status=400, mimetype="text/plain")

    @app.errorhandler(HTTPException)
    def http_error(error):
        # A missing key must still produce an explicit setup page without CSRF rendering.
        return render_template(
            "error.html", title=error.name, message=error.description, code=error.code
        ), error.code

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template(
            "error.html",
            title="Application error",
            message="The request could not be completed. Review local diagnostics.",
            code=500,
        ), 500

    db.init_app(app)
    migrate.init_app(app, db, directory=str(Path(__file__).resolve().parent.parent / "migrations"))
    csrf.init_app(app)
    from toolkit import models  # noqa: F401
    from toolkit.auth import auth
    from toolkit.reports import reports
    from toolkit.views import web

    app.register_blueprint(auth)
    app.register_blueprint(web)
    app.register_blueprint(reports)
    from toolkit.tasks import init_celery

    init_celery(app)
    return app
