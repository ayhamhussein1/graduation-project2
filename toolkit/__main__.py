"""Local setup/diagnosis/serve commands. Never installs or launches scanning tools."""

import json
import os
import re
import tempfile
from dataclasses import replace
from pathlib import Path

import click
from flask_migrate import upgrade
from werkzeug.security import generate_password_hash

from toolkit import create_app
from toolkit.config import initialize_config, instance_directory, write_private_json
from toolkit.diagnostics import diagnose
from toolkit.extensions import db
from toolkit.models import Account


@click.group()
def cli():
    """Local authorized-laboratory toolkit."""


@cli.command()
@click.option("--username", prompt=True)
@click.password_option(confirmation_prompt=True)
def setup(username, password):
    """Generate a local secret, migrate the database and create the single account."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username):
        raise click.ClickException("Username requires 3–40 letters, digits, underscores or dots.")
    if not 12 <= len(password) <= 256:
        raise click.ClickException("Use a password containing 12–256 characters.")
    directory = instance_directory()
    initialize_config(directory)
    app = create_app()
    with app.app_context():
        upgrade()
        if db.session.scalar(db.select(db.func.count()).select_from(Account)):
            raise click.ClickException("Account already exists; setup will not replace it.")
        db.session.add(Account(username=username, password_hash=generate_password_hash(password)))
        db.session.commit()
        if os.name == "posix":
            (directory / "toolkit.sqlite").chmod(0o600)
    click.echo("Local account created. No lab targets are approved and no scans are enabled.")


@cli.command()
def doctor():
    """Print non-sensitive dependency availability; never runs a network scan."""
    click.echo(json.dumps(diagnose(), indent=2))


@cli.command("recover-jobs")
def recover_jobs():
    """Recover stale queue entries/dead workers; preserve active work and partial logs."""
    from toolkit.jobs import recover_interrupted

    app = create_app()
    with app.app_context():
        recovered = recover_interrupted()
    click.echo(f"Recovered {len(recovered)} interrupted job(s). No scan was started.")


@cli.command("enable-lab")
@click.option("--web", is_flag=True, help="Also enable the fixed isolated Nikto HTTP laboratory.")
@click.option("--sql", is_flag=True, help="Also enable the fixed SQLMap GET comparison laboratory.")
@click.option("--ssh", is_flag=True, help="Also enable the fixed synthetic-account SSH laboratory.")
def enable_lab(web, sql, ssh):
    """Verify and approve only the built-in, isolated ephemeral laboratory."""
    from toolkit.adapters.nmap import NmapAdapter
    from toolkit.contracts import TargetSpec
    from toolkit.runner import run_command

    sql = sql or ssh
    try:
        adapter = NmapAdapter()
        if web or sql:
            from toolkit.adapters.nikto import NiktoAdapter

            NiktoAdapter()  # Validate the installed version before changing approval.
        if sql:
            from toolkit.adapters.sqlmap import LAB_TARGETS, SQLMapAdapter

            sql_adapter = SQLMapAdapter()
        if ssh:
            from toolkit.adapters.hydra import LAB_TARGETS as SSH_TARGETS
            from toolkit.adapters.hydra import HydraAdapter

            ssh_adapter = HydraAdapter()
        with tempfile.TemporaryDirectory(prefix="toolkit-lab-preflight-") as temporary:
            directory = Path(temporary).resolve()
            spec = adapter.build_command(
                TargetSpec("network", "127.0.0.1", (18080, 18081)), adapter.profile, directory
            )
            preflight = replace(
                spec,
                arguments=(*spec.arguments[:-1], "--preflight"),
                timeout_seconds=15,
                structured_output_name=None,
            )
            result = run_command(preflight, directory)
        if result.state != "completed" or not result.cleanup_confirmed:
            raise ValueError("Isolated laboratory preflight did not complete")
        evidence = json.loads(result.output)
        if evidence.get("status") != "PASSED":
            raise ValueError("Isolated laboratory preflight was not verified")
        if sql:
            with tempfile.TemporaryDirectory(prefix="toolkit-sql-preflight-") as temporary:
                directory = Path(temporary).resolve()
                spec = sql_adapter.build_command(
                    LAB_TARGETS["vulnerable"], sql_adapter.profile, directory
                )
                sql_preflight = replace(
                    spec,
                    arguments=(*spec.arguments[:-1], "--sqlmap-preflight"),
                    timeout_seconds=15,
                    structured_output_name=None,
                )
                result = run_command(sql_preflight, directory)
            if (
                result.state != "completed"
                or not result.cleanup_confirmed
                or json.loads(result.output).get("status") != "PASSED"
            ):
                raise ValueError("Isolated SQL laboratory preflight was not verified")
        if ssh:
            with tempfile.TemporaryDirectory(prefix="toolkit-ssh-preflight-") as temporary:
                directory = Path(temporary).resolve()
                spec = ssh_adapter.build_command(
                    SSH_TARGETS["success"], ssh_adapter.profile, directory
                )
                ssh_preflight = replace(
                    spec,
                    arguments=(*spec.arguments[:-1], "--hydra-preflight"),
                    timeout_seconds=20,
                    structured_output_name=None,
                )
                result = run_command(ssh_preflight, directory)
            if (
                result.state != "completed"
                or not result.cleanup_confirmed
                or json.loads(result.output).get("status") != "PASSED"
            ):
                raise ValueError("Isolated SSH laboratory preflight was not verified")
        instance = instance_directory()
        config_path = initialize_config(instance)
        config = json.loads(config_path.read_text(encoding="utf-8"))
        service = {"kind": "network", "address": "127.0.0.1", "ports": "18080,18081"}
        if service not in config["allowed_targets"]:
            config["allowed_targets"].append(service)
        if web or sql:
            web_service = {"kind": "web", "address": "http://127.0.0.1:18080/", "ports": "18080"}
            if web_service not in config["allowed_targets"]:
                config["allowed_targets"].append(web_service)
        if sql:
            for target in LAB_TARGETS.values():
                sql_service = {"kind": "web", "address": target.address, "ports": "18080"}
                if sql_service not in config["allowed_targets"]:
                    config["allowed_targets"].append(sql_service)
        if ssh:
            for target in SSH_TARGETS.values():
                service = {"kind": "ssh", "address": target.address, "ports": str(target.ports[0])}
                if service not in config["allowed_targets"]:
                    config["allowed_targets"].append(service)
        config["builtin_lab"] = (
            "four-tool-loopback-v1"
            if ssh or config.get("builtin_lab") == "four-tool-loopback-v1"
            else
            "web-sql-loopback-v1"
            if sql or config.get("builtin_lab") == "web-sql-loopback-v1"
            else (
                "nmap-nikto-loopback-v1"
                if web or config.get("builtin_lab") == "nmap-nikto-loopback-v1"
                else "nmap-loopback-v1"
            )
        )
        pending = instance / "config.lab-pending.json"
        write_private_json(pending, config)
        pending.replace(config_path)
    except (OSError, ValueError, RuntimeError) as exc:
        raise click.ClickException(
            "The built-in lab could not be enabled. Review isolation and tool availability."
        ) from exc
    click.echo(
        "Approved isolated Nmap lab: 127.0.0.1 TCP 18080 (dedicated HTTP),18081 (closed). "
        "Each scan creates its own network namespace; these are not host services. "
        "No security scan was run by this preflight. Restart web and worker."
    )
    if web or sql:
        click.echo(
            "Nikto headers/methods profile approved only for "
            "http://127.0.0.1:18080/ inside the lab."
        )
    if sql:
        click.echo(
            "SQLMap Boolean GET profile approved only for /sql/vulnerable and /sql/fixed "
            "inside the isolated lab, with the fixed id parameter. No data dumping is enabled."
        )
    if ssh:
        click.echo(
            "Hydra SSH profile approved only for ephemeral 127.0.0.1 ports18022/18023 "
            "inside the isolated lab, using three newly generated synthetic candidates. "
            "No host SSH account is tested and no shell channel is permitted."
        )


@cli.command()
@click.option("--port", default=5000, type=click.IntRange(1024, 65535), show_default=True)
def serve(port):
    """Serve on loopback with Waitress, without debugger or root privileges."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise click.ClickException("Run the web application as an unprivileged user.")
    app = create_app()
    if not app.config.get("SECRET_KEY"):
        raise click.ClickException("Run python -m toolkit setup first.")
    from waitress import serve as serve_http

    click.echo(f"Local toolkit: http://127.0.0.1:{port}")
    serve_http(app, host="127.0.0.1", port=port, threads=4)


if __name__ == "__main__":
    cli()
