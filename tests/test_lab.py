"""Mocked lab guards; ordinary pytest never creates a listener or runs Nmap."""

import errno
import json
import stat
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from toolkit import lab_runner as lab
from toolkit.lab_runner import LabServer


@pytest.fixture(autouse=True)
def forbid_real_network_or_executables(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Ordinary lab tests must not create services or execute external commands.")

    monkeypatch.setattr(lab.subprocess, "run", forbidden)
    monkeypatch.setattr(lab.socket, "socket", forbidden)
    monkeypatch.setattr(lab, "LabServer", forbidden)


@pytest.fixture
def namespace_files(monkeypatch):
    monkeypatch.setattr(lab.platform, "system", lambda: "Linux")
    monkeypatch.setattr(lab.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(lab.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(lab.os, "getppid", lambda: 1234)
    monkeypatch.setattr(
        lab.Path, "read_text", lambda *args, **kwargs: "Uid:\t1000 1000 1000 1000\n"
    )
    values = {"/proc/self/ns/net": "net:[222]", "/proc/1234/ns/net": "net:[111]"}
    monkeypatch.setattr(lab.os, "readlink", lambda path: values[str(path)])
    return values


def test_host_namespace_is_rejected_before_any_listener_or_command(namespace_files, capsys):
    namespace_files["/proc/self/ns/net"] = namespace_files["/proc/1234/ns/net"]
    assert lab.main(["--outer-netns", "net:[111]", "--scan"]) == 1
    evidence = json.loads(capsys.readouterr().out)
    assert evidence["status"] == "FAILED"
    assert "network namespace" in evidence["reason"]


@pytest.mark.parametrize("problem", ["unreadable", "other_uid", "reparented"])
def test_parent_ownership_cannot_be_bypassed(namespace_files, monkeypatch, problem):
    if problem == "unreadable":
        monkeypatch.setattr(lab.os, "readlink", Mock(side_effect=PermissionError))
    elif problem == "other_uid":
        monkeypatch.setattr(lab.Path, "read_text", lambda *a, **k: "Uid: 0 0 0 0\n")
    else:
        monkeypatch.setattr(lab.os, "getppid", Mock(side_effect=[1234, 1235]))
    with pytest.raises(lab.LabError):
        lab.verify_namespace("net:[111]")


@pytest.mark.parametrize("recorded", ["", "net:[wrong]", "net:111", "/proc/1/ns/net"])
def test_malformed_recorded_namespace_is_rejected_before_execution(namespace_files, recorded):
    with pytest.raises(lab.LabError, match="recorded outer network namespace"):
        lab.verify_namespace(recorded)


def test_loopback_is_brought_up_and_only_exact_lab_scope_is_returned(namespace_files, monkeypatch):
    commands = []
    monkeypatch.setattr(lab, "_trusted_executable", lambda path: path)

    def ip(arguments):
        commands.append(arguments)
        if arguments == ["link", "set", "dev", "lo", "up"]:
            return ""
        if "link" in arguments:
            return json.dumps([{"ifname": "lo", "flags": ["LOOPBACK", "UP"]}])
        return json.dumps([{"dst": "127.0.0.0/8", "dev": "lo"}]) if "-4" in arguments else "[]"

    monkeypatch.setattr(lab, "_ip", ip)
    result = lab.verify_namespace("net:[111]")
    assert ["link", "set", "dev", "lo", "up"] in commands
    assert result["namespace"] != result["parent_namespace"]
    assert result["uid"] == result["parent_uid"] == 1000
    assert result["interfaces"] == ["lo"] and result["default_routes"] == []
    assert result["routes"] == [{"dst": "127.0.0.0/8", "dev": "lo"}]
    assert result["scope"] == {"kind": "network", "address": "127.0.0.1", "ports": [18080, 18081]}


@pytest.mark.parametrize("problem", ["interface", "default", "outside", "gateway", "invalid_json"])
def test_nonisolated_or_unverified_network_is_rejected(namespace_files, monkeypatch, problem):
    monkeypatch.setattr(lab, "_trusted_executable", lambda path: path)

    def ip(arguments):
        if "link" in arguments:
            if problem == "interface":
                return '[{"ifname":"lo"},{"ifname":"eth0"}]'
            if problem == "invalid_json":
                return "not-json"
            return '[{"ifname":"lo","flags":["UP"]}]'
        route = {"dst": "default", "dev": "lo"}
        if problem == "outside":
            route["dst"] = "192.168.56.0/24"
        elif problem == "gateway":
            route.update(dst="127.0.0.0/8", gateway="127.0.0.2")
        return json.dumps([route])

    monkeypatch.setattr(lab, "_ip", ip)
    with pytest.raises(lab.LabError):
        lab.verify_namespace("net:[111]")


def test_user_writable_executable_is_rejected(monkeypatch):
    monkeypatch.setattr(lab.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(
        lab.os,
        "stat",
        lambda *a, **k: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o755,
            st_uid=1000,
        ),
    )
    with pytest.raises(lab.LabError, match="not user-writable"):
        lab._trusted_executable(lab.NMAP)


def test_fixed_nmap_command_inherits_stdout_and_preserves_output_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(lab, "_trusted_executable", lambda path: path)
    monkeypatch.setattr(lab.os, "getuid", lambda: tmp_path.stat().st_uid, raising=False)
    real_stat = lab.Path.stat

    def private_stat(path, *args, **kwargs):
        result = real_stat(path, *args, **kwargs)
        if path == tmp_path:
            return SimpleNamespace(st_uid=result.st_uid, st_mode=stat.S_IFDIR | 0o700)
        return result

    monkeypatch.setattr(lab.Path, "stat", private_stat)
    calls = []

    def scan(arguments, **kwargs):
        calls.append((arguments, kwargs))
        (tmp_path / "nmap.xml").write_text("<nmaprun/>", encoding="utf-8")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(lab.subprocess, "run", scan)
    lab._scan()
    assert calls[0][0] == [
        "/usr/bin/nmap",
        "-sT",
        "-Pn",
        "-n",
        "-sV",
        "--version-light",
        "--unprivileged",
        "--max-retries",
        "1",
        "--host-timeout",
        "30s",
        "--max-parallelism",
        "1",
        "--no-stylesheet",
        "-p",
        "18080,18081",
        "-oX",
        "nmap.xml",
        "127.0.0.1",
    ]
    assert calls[0][1]["shell"] is False
    assert "stdout" not in calls[0][1] and "capture_output" not in calls[0][1]
    with pytest.raises(lab.LabError, match="existing scan output"):
        lab._scan()
    assert len(calls) == 1


@pytest.mark.parametrize("verified", [True, False])
def test_http_and_reserved_port_close_even_when_preflight_fails(monkeypatch, verified):
    closed, server, thread = Mock(), Mock(), Mock()
    monkeypatch.setattr(lab.socket, "socket", Mock(return_value=closed))
    monkeypatch.setattr(lab, "LabServer", Mock(return_value=server))
    monkeypatch.setattr(lab.threading, "Thread", Mock(return_value=thread))
    monkeypatch.setattr(
        lab,
        "_verify_services",
        Mock(
            side_effect=None if verified else lab.LabError("HTTP response differs"),
        ),
    )
    if verified:
        with lab.lab_service():
            closed.bind.assert_called_once_with(("127.0.0.1", 18081))
            closed.listen.assert_not_called()
    else:
        with pytest.raises(lab.LabError, match="HTTP response differs"), lab.lab_service():
            pytest.fail("An unverified lab must not become available to the scanner.")
    server.shutdown.assert_called_once()
    server.server_close.assert_called_once()
    thread.join.assert_called_once_with(timeout=2)
    closed.close.assert_called_once()


@pytest.mark.parametrize("closed_port", [True, False])
def test_http_identity_and_closed_port_are_actually_checked(monkeypatch, closed_port):
    response = Mock(status=200)
    response.getheader.return_value = "Toolkit-Lab/1.0"
    response.read.return_value = lab.BODY
    connection = Mock()
    connection.getresponse.return_value = response
    monkeypatch.setattr(lab.http.client, "HTTPConnection", Mock(return_value=connection))
    probe = Mock()
    probe.connect_ex.return_value = errno.ECONNREFUSED if closed_port else 0
    context = Mock(__enter__=Mock(return_value=probe), __exit__=Mock(return_value=False))
    monkeypatch.setattr(lab.socket, "socket", Mock(return_value=context))
    if closed_port:
        lab._verify_services()
    else:
        with pytest.raises(lab.LabError, match="not confirmed closed"):
            lab._verify_services()
    connection.request.assert_called_once_with("GET", "/")
    connection.close.assert_called_once()
    probe.connect_ex.assert_called_once_with(("127.0.0.1", 18081))


def test_preflight_never_invokes_scanner_and_reports_service_stopped(monkeypatch, capsys):
    scope = {"namespace": "net:[222]", "parent_namespace": "net:[111]"}
    monkeypatch.setattr(lab, "verify_namespace", lambda outer: scope)
    stopped = []

    @contextmanager
    def service():
        yield
        stopped.append(True)

    monkeypatch.setattr(lab, "lab_service", service)
    assert lab.main(["--outer-netns", "net:[111]", "--preflight"]) == 0
    assert stopped == [True]
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "PASSED" and result["mode"] == "preflight"
    assert result["lab_stopped"] and result["closed_port_verified"]


def test_command_line_cannot_accept_raw_target_or_output():
    with pytest.raises(SystemExit) as failure:
        lab.main(
            [
                "--outer-netns",
                "net:[111]",
                "--scan",
                "--target",
                "192.168.56.1",
                "--output",
                "arbitrary.xml",
            ]
        )
    assert failure.value.code == 2


@pytest.mark.parametrize(
    "error_type", [ConnectionResetError, BrokenPipeError, TimeoutError, RuntimeError]
)
def test_http_probe_errors_never_log_exception_tracebacks_or_request_data(capsys, error_type):
    try:
        raise error_type("TEST_ONLY_PRIVATE_PATH_AND_EXCEPTION_CANARY")
    except error_type:
        LabServer.handle_error(None, b"TEST_ONLY_REQUEST_CANARY", ("TEST_ONLY_PEER_CANARY", 18080))
    captured = capsys.readouterr()
    assert captured.out == ""
    expected = "Lab HTTP request could not be completed.\n" if error_type is RuntimeError else ""
    assert captured.err == expected
    assert "Traceback" not in captured.err
    assert "TEST_ONLY" not in captured.err
