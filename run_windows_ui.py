"""Lightweight Windows local UI preview launcher (Flask/Waitress + SQLite only).

Starts the web interface directly on http://127.0.0.1:5000 without requiring
Redis, Celery, or Linux unshare namespaces. Intended strictly for local
UI/CSS/template preview on Windows (and works cross-platform for UI checks).

No real scanners or network probes are enabled. No default password is
hardcoded; on first launch a random runtime password is generated for the
isolated preview instance and stored only inside the git-ignored preview
directory. Pass --seed-synthetic to populate clearly labelled synthetic
fixtures so History, Results, and Reports can be previewed with records.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import re
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from flask_migrate import upgrade
from waitress import serve as serve_http
from werkzeug.security import generate_password_hash

from toolkit import create_app
from toolkit.config import initialize_config
from toolkit.extensions import db
from toolkit.models import Account, Assessment, Scan, ScanResult, Target

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_PREVIEW_INSTANCE = PROJECT_ROOT / "instance" / "windows-ui-preview"
DEFAULT_USERNAME = "preview_user"
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost"}


def resolve_preview_instance(configured: str | None = None) -> Path:
    """Resolve the isolated preview instance directory relative to project root."""
    raw = configured or os.environ.get("TOOLKIT_WINDOWS_PREVIEW_INSTANCE")
    if raw:
        candidate = Path(raw).expanduser()
        return (candidate if candidate.is_absolute() else PROJECT_ROOT / candidate).resolve()
    return DEFAULT_PREVIEW_INSTANCE.resolve()


def _write_credentials_note(path: Path, username: str, password: str) -> None:
    content = (
        "# Local Windows UI preview credentials (auto-generated at runtime; git-ignored).\n"
        f"username={username}\n"
        f"password={password}\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
    else:
        path.write_text(content, encoding="utf-8")


def ensure_preview_account(
    instance_dir: Path,
    *,
    username: str = DEFAULT_USERNAME,
    prompt_password: bool = False,
) -> tuple[str, str | None, Path]:
    """Ensure one local account exists in the preview SQLite DB without hardcoded defaults."""
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username requires 3-40 letters, digits, underscores, hyphens or dots.")
    note_path = instance_dir / "preview-credentials.txt"
    existing = db.session.execute(db.select(Account).limit(1)).scalar_one_or_none()
    if existing is not None:
        return existing.username, None, note_path

    if prompt_password:
        entered = getpass.getpass(f"Create preview password for '{username}' (12-256 chars): ")
        confirm = getpass.getpass("Confirm preview password: ")
        if entered != confirm:
            raise ValueError("Passwords did not match.")
        if not 12 <= len(entered) <= 256:
            raise ValueError("Use a password containing 12-256 characters.")
        password = entered
    else:
        password = secrets.token_urlsafe(18)

    db.session.add(Account(username=username, password_hash=generate_password_hash(password)))
    db.session.commit()
    if not prompt_password:
        _write_credentials_note(note_path, username, password)
    return username, password, note_path


def _synthetic_sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def seed_synthetic_preview_data(account_id: int) -> bool:
    """Populate clearly labelled synthetic records if the preview DB has no assessments.

    These records are synthetic UI fixtures only, never actual scanner runs.
    """
    if db.session.scalar(db.select(db.func.count()).select_from(Assessment)):
        return False

    now = datetime.now(UTC)
    t0 = (now - timedelta(minutes=18)).isoformat(timespec="microseconds")
    t1 = (now - timedelta(minutes=17, seconds=50)).isoformat(timespec="microseconds")
    t2 = (now - timedelta(minutes=12)).isoformat(timespec="microseconds")
    t3 = (now - timedelta(minutes=11, seconds=40)).isoformat(timespec="microseconds")
    t4 = (now - timedelta(minutes=5)).isoformat(timespec="microseconds")
    t5 = (now - timedelta(minutes=4, seconds=52)).isoformat(timespec="microseconds")

    assessment = Assessment(
        created_by_id=account_id,
        name="[SYNTHETIC UI PREVIEW] Local Lab Walkthrough",
        description="Synthetic fixture records generated for Windows UI/CSS preview only.",
        scope_description=(
            "SYNTHETIC FIXTURE ONLY — no network scan was executed. "
            "Demonstrates Dashboard, Assessment, History, Scan Detail, Results, and Reports views."
        ),
    )
    db.session.add(assessment)
    db.session.flush()

    net_target = Target(
        assessment_id=assessment.id,
        label="Synthetic Loopback Network Fixture",
        kind="network",
        address="127.0.0.1",
        ports=[18080, 18081],
        path="",
    )
    web_target = Target(
        assessment_id=assessment.id,
        label="Synthetic Loopback Web Fixture",
        kind="web",
        address="http://127.0.0.1:18080/",
        ports=[18080],
        path="/",
    )
    db.session.add_all([net_target, web_target])
    db.session.flush()

    nmap_scan = Scan(
        assessment_id=assessment.id,
        target_id=net_target.id,
        tool_name="nmap",
        tool_version="7.94SVN (SYNTHETIC)",
        profile_name="nmap-connect",
        target_snapshot={
            "kind": "network",
            "address": "127.0.0.1",
            "ports": [18080, 18081],
            "path": "",
        },
        profile_snapshot={
            "name": "nmap-connect",
            "timeout_seconds": 60,
            "synthetic_preview": True,
        },
        status="completed",
        active_slot=None,
        process_state="cleaned",
        queued_at=t0,
        started_at=t0,
        finished_at=t1,
        redacted_log=(
            "[SYNTHETIC UI PREVIEW] Not a real scan.\n"
            "Observed TCP 18080 open and TCP 18081 closed in synthetic fixture.\n"
        ),
    )
    nikto_scan = Scan(
        assessment_id=assessment.id,
        target_id=web_target.id,
        tool_name="nikto",
        tool_version="2.5.0 (SYNTHETIC)",
        profile_name="nikto-web",
        target_snapshot={
            "kind": "web",
            "address": "http://127.0.0.1:18080/",
            "ports": [18080],
            "path": "/",
        },
        profile_snapshot={
            "name": "nikto-web",
            "timeout_seconds": 90,
            "synthetic_preview": True,
        },
        status="completed",
        active_slot=None,
        process_state="cleaned",
        queued_at=t2,
        started_at=t2,
        finished_at=t3,
        redacted_log=(
            "[SYNTHETIC UI PREVIEW] Not a real scan.\n"
            "Synthetic header check fixture completed with 1 potential finding and 1 observation.\n"
        ),
    )
    sqlmap_scan = Scan(
        assessment_id=assessment.id,
        target_id=web_target.id,
        tool_name="sqlmap",
        tool_version="1.8.7#stable (SYNTHETIC)",
        profile_name="sqlmap-get",
        target_snapshot={
            "kind": "web",
            "address": "http://127.0.0.1:18080/sql/fixed",
            "ports": [18080],
            "path": "/sql/fixed",
        },
        profile_snapshot={
            "name": "sqlmap-get",
            "timeout_seconds": 180,
            "synthetic_preview": True,
        },
        status="cancelled",
        active_slot=None,
        process_state="cleaned",
        queued_at=t4,
        started_at=t4,
        finished_at=t5,
        cancel_requested_at=t5,
        failure_reason=(
            "Cancelled in synthetic preview fixture; partial evidence cannot prove safety."
        ),
        redacted_log="[SYNTHETIC UI PREVIEW] Operator cancellation fixture.\n",
    )
    db.session.add_all([nmap_scan, nikto_scan, sqlmap_scan])
    db.session.flush()

    db.session.add_all(
        [
            ScanResult(
                scan_id=nmap_scan.id,
                conclusion="not_tested",
                parser_version="nmap-xml-v1",
                process_exit_code=0,
                partial=False,
                conclusion_basis=(
                    "SYNTHETIC FIXTURE: Port discovery records observations only and does not "
                    "establish vulnerability or security."
                ),
                structured_output={
                    "synthetic": True,
                    "provenance": {
                        "format": "xml",
                        "sha256": _synthetic_sha256("synthetic-nmap-preview-v1"),
                        "redacted": True,
                        "synthetic": True,
                        "bytes": 512,
                    },
                    "findings": [],
                    "observations": [
                        {
                            "title": "TCP port 18080 open (synthetic fixture)",
                            "tool_name": "nmap",
                            "target": "127.0.0.1",
                            "location": "127.0.0.1:18080/tcp",
                            "category": "port-inventory",
                            "severity": "Informational",
                            "severity_basis": "Open port observation; not a vulnerability.",
                            "confidence": "High",
                            "recommendation": "Verify expected lab service exposure.",
                            "references": [],
                            "verification_status": "observed",
                            "evidence": "SYNTHETIC FIXTURE: 18080/tcp open unknown",
                            "source_id": "SYNTHETIC-NMAP-18080",
                            "tool_version": "7.94SVN (SYNTHETIC)",
                            "observed_at": t1,
                        },
                        {
                            "title": "TCP port 18081 closed (synthetic fixture)",
                            "tool_name": "nmap",
                            "target": "127.0.0.1",
                            "location": "127.0.0.1:18081/tcp",
                            "category": "port-inventory",
                            "severity": "Informational",
                            "severity_basis": "Closed port inventory observation.",
                            "confidence": "High",
                            "recommendation": (
                                "No action required for reserved closed fixture port."
                            ),
                            "references": [],
                            "verification_status": "observed",
                            "evidence": "SYNTHETIC FIXTURE: 18081/tcp closed",
                            "source_id": "SYNTHETIC-NMAP-18081",
                            "tool_version": "7.94SVN (SYNTHETIC)",
                            "observed_at": t1,
                        },
                    ],
                },
            ),
            ScanResult(
                scan_id=nikto_scan.id,
                conclusion="detected",
                parser_version="nikto-xml-v1",
                process_exit_code=1,
                partial=False,
                conclusion_basis=(
                    "SYNTHETIC FIXTURE: Missing defensive response header reported as a potential "
                    "configuration finding pending manual verification."
                ),
                structured_output={
                    "synthetic": True,
                    "provenance": {
                        "format": "xml",
                        "sha256": _synthetic_sha256("synthetic-nikto-preview-v1"),
                        "redacted": True,
                        "synthetic": True,
                        "bytes": 640,
                    },
                    "findings": [
                        {
                            "title": "Missing X-Content-Type-Options header (synthetic fixture)",
                            "tool_name": "nikto",
                            "target": "http://127.0.0.1:18080/",
                            "location": "http://127.0.0.1:18080/",
                            "category": "http-headers",
                            "severity": "Low",
                            "severity_basis": (
                                "Defensive hardening header absent in synthetic response."
                            ),
                            "confidence": "Medium",
                            "recommendation": "Send X-Content-Type-Options: nosniff on responses.",
                            "references": ["OWASP Secure Headers Project"],
                            "verification_status": "unverified",
                            "evidence": (
                                "SYNTHETIC FIXTURE: The X-Content-Type-Options header is not set."
                            ),
                            "source_id": "SYNTHETIC-NIKTO-999103",
                            "tool_version": "2.5.0 (SYNTHETIC)",
                            "observed_at": t3,
                        }
                    ],
                    "observations": [
                        {
                            "title": "Allowed HTTP methods observed (synthetic fixture)",
                            "tool_name": "nikto",
                            "target": "http://127.0.0.1:18080/",
                            "location": "http://127.0.0.1:18080/",
                            "category": "http-options",
                            "severity": "Informational",
                            "severity_basis": "Informational service capability observation.",
                            "confidence": "High",
                            "recommendation": "Confirm allowed methods match application design.",
                            "references": [],
                            "verification_status": "observed",
                            "evidence": "SYNTHETIC FIXTURE: Allowed HTTP Methods: GET, HEAD.",
                            "source_id": "SYNTHETIC-NIKTO-OPTIONS",
                            "tool_version": "2.5.0 (SYNTHETIC)",
                            "observed_at": t3,
                        }
                    ],
                },
            ),
            ScanResult(
                scan_id=sqlmap_scan.id,
                conclusion="inconclusive",
                parser_version="sqlmap-json-v1",
                process_exit_code=None,
                partial=True,
                conclusion_basis=(
                    "SYNTHETIC FIXTURE: Cancelled before completion; partial execution cannot "
                    "establish a clean target."
                ),
                structured_output={
                    "synthetic": True,
                    "provenance": {
                        "format": "json",
                        "sha256": _synthetic_sha256("synthetic-sqlmap-preview-v1"),
                        "redacted": True,
                        "synthetic": True,
                        "bytes": 256,
                    },
                    "findings": [],
                    "observations": [],
                },
            ),
        ]
    )
    db.session.commit()
    return True


def prepare_preview_app(
    instance_dir: Path,
    *,
    username: str = DEFAULT_USERNAME,
    prompt_password: bool = False,
    seed_synthetic: bool = False,
):
    """Initialize preview config/SQLite DB and build the Flask app without Redis/Celery/unshare."""
    instance_dir = instance_dir.expanduser().resolve()
    instance_dir.mkdir(parents=True, exist_ok=True)
    initialize_config(instance_dir)

    app = create_app(
        {
            "INSTANCE_PATH": str(instance_dir),
            "BUILTIN_LAB": None,
            "TOOL_ADAPTERS": {},
            "ALLOWED_TARGETS": [],
            "TEMPLATES_AUTO_RELOAD": True,
            "SEND_FILE_MAX_AGE_DEFAULT": 0,
        }
    )
    with app.app_context():
        upgrade()
        resolved_user, generated_password, note_path = ensure_preview_account(
            instance_dir,
            username=username,
            prompt_password=prompt_password,
        )
        seeded = False
        if seed_synthetic:
            account = db.session.execute(db.select(Account).limit(1)).scalar_one()
            seeded = seed_synthetic_preview_data(account.id)
    return app, resolved_user, generated_password, note_path, seeded


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Start the Flask/Waitress UI and SQLite database locally on 127.0.0.1 "
            "for Windows UI/CSS/template preview (no Redis, Celery, or unshare required)."
        )
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind address only (127.0.0.1 or localhost). Default: 127.0.0.1",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5000,
        help="Local TCP port (1024-65535). Default: 5000",
    )
    parser.add_argument(
        "--instance-dir",
        help=(
            "Isolated preview instance directory "
            "(default: TOOLKIT_WINDOWS_PREVIEW_INSTANCE or ./instance/windows-ui-preview)"
        ),
    )
    parser.add_argument(
        "--username",
        default=DEFAULT_USERNAME,
        help=f"Preview account username if creating a new preview DB (default: {DEFAULT_USERNAME})",
    )
    parser.add_argument(
        "--prompt-password",
        action="store_true",
        help="Prompt interactively for the preview password instead of generating a random one.",
    )
    parser.add_argument(
        "--seed-synthetic",
        action="store_true",
        help=(
            "Populate clearly labelled synthetic fixture records (assessment, targets, scans, "
            "findings/observations) into an empty preview DB for UI inspection."
        ),
    )
    parser.add_argument(
        "--init-only",
        action="store_true",
        help="Initialize/migrate the preview instance and exit without starting the HTTP server.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.host not in LOOPBACK_HOSTS:
        print(
            "Refused: Windows UI preview binds only to loopback (127.0.0.1 or localhost).",
            file=sys.stderr,
        )
        return 2
    if not 1024 <= args.port <= 65535:
        print("Refused: Port must be between 1024 and 65535.", file=sys.stderr)
        return 2

    instance_dir = resolve_preview_instance(args.instance_dir)
    try:
        app, username, password, note_path, seeded = prepare_preview_app(
            instance_dir,
            username=args.username,
            prompt_password=args.prompt_password,
            seed_synthetic=args.seed_synthetic,
        )
    except ValueError as exc:
        print(f"Preview setup failed: {exc}", file=sys.stderr)
        return 1

    url = f"http://{args.host}:{args.port}"
    print("=" * 68)
    print("Penetration Testing Toolkit — Windows Local UI Preview")
    print("=" * 68)
    print(f"URL:              {url}/login")
    print(f"Preview instance: {instance_dir}")
    print("Scanners / lab:   DISABLED (UI preview only; no Redis, Celery, or unshare)")
    print("Template reload:  ENABLED (edit templates/CSS and refresh browser)")
    print(f"Username:         {username}")
    if password is not None:
        if args.prompt_password:
            print("Password:         (set interactively)")
        else:
            print(f"Password:         {password}")
            print(f"Saved note:       {note_path}")
    elif note_path.is_file():
        print(f"Saved note:       {note_path}")
    else:
        print("Password:         (existing preview account in SQLite)")
    if seeded:
        print("Synthetic data:   Seeded clearly labelled [SYNTHETIC UI PREVIEW] records")
    elif args.seed_synthetic:
        print("Synthetic data:   Existing assessment records preserved")
    print("=" * 68)

    if args.init_only:
        return 0

    try:
        serve_http(app, host=args.host, port=args.port, threads=4)
    except KeyboardInterrupt:
        print("\nWindows UI preview server stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
