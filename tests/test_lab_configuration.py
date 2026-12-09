"""Approval/availability regressions with synthetic probes, never actual scanners."""

from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from toolkit import create_app
from toolkit.__main__ import cli
from toolkit.adapters import hydra, nikto, nmap, sqlmap
from toolkit.config import load_config, write_private_json
from toolkit.contracts import PROFILES, CommandSpec
from toolkit.runner import RunOutcome


@pytest.fixture
def probes(monkeypatch, tmp_path):
    calls = []

    class NmapProbe:
        profile = PROFILES["nmap-connect"]

        def build_command(self, target, profile, directory):
            calls.append((target, profile))
            return CommandSpec(tmp_path / "unshare", ("--scan",), 120, 1024)

    monkeypatch.setattr(nmap, "NmapAdapter", NmapProbe)
    monkeypatch.setattr(
        nikto, "NiktoAdapter", lambda: SimpleNamespace(profile=PROFILES["nikto-web"])
    )

    class SQLProbe:
        profile = PROFILES["sqlmap-get"]

        def build_command(self, target, profile, directory):
            calls.append((target, profile))
            return CommandSpec(tmp_path / "unshare", ("--sqlmap-vulnerable",), 180, 1024)

    monkeypatch.setattr(sqlmap, "SQLMapAdapter", SQLProbe)

    class SSHProbe:
        profile = PROFILES["hydra-ssh"]

        def build_command(self, target, profile, directory):
            calls.append((target, profile))
            return CommandSpec(tmp_path / "unshare", ("--hydra-success",), 60, 1024)

    monkeypatch.setattr(hydra, "HydraAdapter", SSHProbe)

    def preflight(spec, directory):
        assert spec.arguments in {("--preflight",), ("--sqlmap-preflight",), ("--hydra-preflight",)}
        return RunOutcome("completed", 0, '{"status":"PASSED"}', False, None, 1)

    monkeypatch.setattr("toolkit.runner.run_command", preflight)
    monkeypatch.setenv("TOOLKIT_INSTANCE_PATH", str(tmp_path / "instance"))
    return calls


def test_web_opt_in_preserves_config_and_never_downgrades_on_later_default(probes, tmp_path):
    instance = tmp_path / "instance"
    config = {
        "secret_key": "SYNTHETIC_TEST_ONLY_" + "a" * 40,
        "allowed_targets": [{"kind": "network", "address": "127.0.0.2", "ports": "1234"}],
    }
    write_private_json(instance / "config.json", config)
    runner = CliRunner()
    assert runner.invoke(cli, ["enable-lab", "--web"]).exit_code == 0
    loaded = load_config(instance)
    assert loaded["secret_key"] == config["secret_key"]
    assert loaded["allowed_targets"][0] == config["allowed_targets"][0]
    assert loaded["builtin_lab"] == "nmap-nikto-loopback-v1"
    assert {"kind": "web", "address": "http://127.0.0.1:18080/", "ports": "18080"} in loaded[
        "allowed_targets"
    ]
    assert runner.invoke(cli, ["enable-lab"]).exit_code == 0
    assert load_config(instance) == loaded
    assert len(probes) == 2


def test_missing_web_tool_keeps_existing_approval_unchanged(probes, tmp_path, monkeypatch):
    runner = CliRunner()
    assert runner.invoke(cli, ["enable-lab"]).exit_code == 0
    path = tmp_path / "instance" / "config.json"
    original = path.read_bytes()

    def missing():
        raise ValueError("SYNTHETIC missing tool")

    monkeypatch.setattr(nikto, "NiktoAdapter", missing)
    assert runner.invoke(cli, ["enable-lab", "--web"]).exit_code != 0
    assert path.read_bytes() == original


def test_ssh_approval_requires_preflight_and_preserves_all_previous_scopes(probes, tmp_path):
    runner = CliRunner()
    assert runner.invoke(cli, ["enable-lab", "--ssh"]).exit_code == 0
    config = load_config(tmp_path / "instance")
    assert config["builtin_lab"] == "four-tool-loopback-v1"
    assert len(config["allowed_targets"]) == 6
    assert [item for item in config["allowed_targets"] if item["kind"] == "ssh"] == [
        {"kind": "ssh", "address": "127.0.0.1", "ports": "18022"},
        {"kind": "ssh", "address": "127.0.0.1", "ports": "18023"},
    ]
    assert runner.invoke(cli, ["enable-lab", "--sql"]).exit_code == 0
    assert load_config(tmp_path / "instance") == config


def test_failed_ssh_preflight_never_changes_existing_config(probes, tmp_path, monkeypatch):
    runner = CliRunner()
    assert runner.invoke(cli, ["enable-lab", "--sql"]).exit_code == 0
    path = tmp_path / "instance" / "config.json"
    original = path.read_bytes()

    def fail_ssh(spec, directory):
        if spec.arguments == ("--hydra-preflight",):
            return RunOutcome("failed", 1, '{"status":"FAILED"}', True, "failed", 1)
        return RunOutcome("completed", 0, '{"status":"PASSED"}', False, None, 1)

    monkeypatch.setattr("toolkit.runner.run_command", fail_ssh)
    assert runner.invoke(cli, ["enable-lab", "--ssh"]).exit_code != 0
    assert path.read_bytes() == original


def test_unavailable_hydra_does_not_remove_other_adapters(probes, app_config, monkeypatch):
    def missing():
        raise ValueError("SYNTHETIC unavailable")

    monkeypatch.setattr(hydra, "HydraAdapter", missing)
    app = create_app({**app_config, "BUILTIN_LAB": "four-tool-loopback-v1"})
    assert set(app.config["TOOL_ADAPTERS"]) == {"nmap-connect", "nikto-web", "sqlmap-get"}
    assert set(app.config["ADAPTER_ERRORS"]) == {"hydra-ssh"}


def test_web_registration_failure_does_not_remove_working_nmap(probes, app_config, monkeypatch):
    def missing():
        raise ValueError("SYNTHETIC unavailable")

    monkeypatch.setattr(nikto, "NiktoAdapter", missing)
    app = create_app({**app_config, "BUILTIN_LAB": "nmap-nikto-loopback-v1"})
    assert set(app.config["TOOL_ADAPTERS"]) == {"nmap-connect"}
    assert set(app.config["ADAPTER_ERRORS"]) == {"nikto-web"}


def test_new_instance_starts_with_no_approvals_or_adapters(app_config, tmp_path):
    app = create_app(app_config)
    assert app.config["TOOL_ADAPTERS"] == {}
    assert app.config["ALLOWED_TARGETS"] == []
    assert app.config["BUILTIN_LAB"] is None


def test_unknown_lab_generation_remains_rejected(tmp_path):
    write_private_json(
        tmp_path / "config.json",
        {
            "secret_key": "SYNTHETIC_TEST_ONLY_" + "a" * 40,
            "allowed_targets": [],
            "builtin_lab": "arbitrary-network",
        },
    )
    with pytest.raises(ValueError, match="Unsupported"):
        load_config(tmp_path)


def test_sql_opt_in_approves_only_exact_paths_and_preserves_them(probes, tmp_path):
    runner = CliRunner()
    assert runner.invoke(cli, ["enable-lab", "--sql"]).exit_code == 0
    config = load_config(tmp_path / "instance")
    assert config["builtin_lab"] == "web-sql-loopback-v1"
    assert len(config["allowed_targets"]) == 4
    assert {
        item["address"] for item in config["allowed_targets"] if "/sql/" in item["address"]
    } == {"http://127.0.0.1:18080/sql/vulnerable", "http://127.0.0.1:18080/sql/fixed"}
    assert runner.invoke(cli, ["enable-lab", "--web"]).exit_code == 0
    assert load_config(tmp_path / "instance") == config
    assert len(probes) == 3  # Two distinct preflights, then the original HTTP preflight.


def test_failed_sql_preflight_never_changes_existing_approval(probes, tmp_path, monkeypatch):
    runner = CliRunner()
    assert runner.invoke(cli, ["enable-lab", "--web"]).exit_code == 0
    path = tmp_path / "instance" / "config.json"
    original = path.read_bytes()

    def fail_sql(spec, directory):
        if spec.arguments == ("--sqlmap-preflight",):
            return RunOutcome("failed", 1, '{"status":"FAILED"}', True, "failed", 1)
        return RunOutcome("completed", 0, '{"status":"PASSED"}', False, None, 1)

    monkeypatch.setattr("toolkit.runner.run_command", fail_sql)
    assert runner.invoke(cli, ["enable-lab", "--sql"]).exit_code != 0
    assert path.read_bytes() == original
