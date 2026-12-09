"""Synthetic subprocess/HTTP doubles only; these tests never execute scanners."""

import hashlib
import io
import json
import stat
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from toolkit import lab_runner as lab

SUMMARY = (
    "+ 12 requests: 0 error(s) and 3 item(s) reported on remote host\n"
    "+ End Time: synthetic fixture\n"
    "+ 1 host(s) tested\n"
)


@pytest.fixture(autouse=True)
def forbid_real_commands_and_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Ordinary unit tests cannot execute tools or create lab listeners.")

    monkeypatch.setattr(lab.subprocess, "run", forbidden)
    monkeypatch.setattr(lab.subprocess, "Popen", forbidden)
    monkeypatch.setattr(lab.socket, "socket", forbidden)
    monkeypatch.setattr(lab, "LabServer", forbidden)


class ProcessDouble:
    def __init__(self, output, returncode=1):
        self.stdout = io.BytesIO(output)
        self.returncode = returncode
        self.killed = False
        self.waited = False

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, *, timeout):
        self.waited = True
        return self.returncode


@pytest.mark.parametrize("returncode", [0, 1])
def test_normal_completion_accepts_findings_exit_status(returncode):
    result = lab._nikto_completion(SUMMARY, returncode)
    assert result == {
        "tool": "nikto",
        "tool_exit_code": returncode,
        "requests": 12,
        "errors": 0,
        "items": 3,
        "hosts_tested": 1,
    }


@pytest.mark.parametrize(
    "output,returncode",
    [
        (SUMMARY, 2),
        (SUMMARY.replace("0 error(s)", "1 error(s)"), 1),
        (SUMMARY.replace("12 requests", "0 requests"), 0),
        (SUMMARY.replace("12 requests", "Scan terminated"), 0),
        (SUMMARY.replace("1 host(s)", "2 host(s)"), 0),
        (SUMMARY.replace("1 host(s) tested", ""), 0),
        (SUMMARY + SUMMARY, 0),
        ("+ ERROR: Host maximum execution time of 60 seconds reached\n" + SUMMARY, 0),
        ("+ ERROR: failed plugin\n" + SUMMARY, 0),
        ("+ End Time: synthetic fixture\n+ 1 host(s) tested\n", 0),
    ],
)
def test_partial_or_erroneous_nikto_is_never_a_completed_scan(output, returncode):
    with pytest.raises(lab.LabError, match="error-free completion"):
        lab._nikto_completion(output, returncode)


def test_fixed_perl_command_has_bounded_stream_and_no_shell(tmp_path, monkeypatch, capsys):
    process = ProcessDouble(SUMMARY.encode())
    spawn = Mock(return_value=process)
    monkeypatch.setattr(lab.subprocess, "Popen", spawn)
    result = lab._nikto_process(tmp_path)
    arguments, options = spawn.call_args
    assert arguments[0] == [
        "/usr/bin/perl",
        "/var/lib/nikto/nikto.pl",
        "-Plugins",
        "headers;httpoptions;report_xml",
        "-ask",
        "no",
        "-nointeractive",
        "-nolookup",
        "-nossl",
        "-host",
        "http://127.0.0.1:18080/",
        "-Format",
        "xml",
        "-output",
        "nikto.xml",
        "-maxtime",
        "60s",
        "-timeout",
        "3",
        "-config",
        "/etc/nikto.conf",
    ]
    assert options["shell"] is False
    assert options["stdin"] == lab.subprocess.DEVNULL
    assert options["stdout"] == lab.subprocess.PIPE
    assert options["stderr"] == lab.subprocess.STDOUT
    assert options["cwd"] == tmp_path
    assert options["env"] == {**lab.ENVIRONMENT, "HOME": str(tmp_path)}
    assert capsys.readouterr().out == SUMMARY
    assert result["tool_exit_code"] == 1
    assert process.waited and not process.killed and process.stdout.closed


@pytest.mark.parametrize("limit", ["runtime", "output"])
def test_nikto_runtime_and_output_limits_kill_owned_process(tmp_path, monkeypatch, capsys, limit):
    process = ProcessDouble(b"A" * 9, returncode=None)
    monkeypatch.setattr(lab.subprocess, "Popen", Mock(return_value=process))
    if limit == "runtime":
        monkeypatch.setattr(lab.time, "monotonic", Mock(side_effect=[0, 121]))
    else:
        monkeypatch.setattr(lab, "NIKTO_OUTPUT_LIMIT", 8)
    with pytest.raises(lab.LabError, match=f"{limit} limit"):
        lab._nikto_process(tmp_path)
    assert process.killed and process.waited and process.stdout.closed
    assert capsys.readouterr().out == ""


@pytest.fixture
def installed_nikto(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    trusted = Mock(side_effect=lambda path: path)
    monkeypatch.setattr(lab, "_trusted_executable", trusted)
    monkeypatch.setattr(lab.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(lab.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(lab.os, "access", lambda *a, **k: False)
    original_stat = lab.os.stat
    directories = {"/", "/usr", "/usr/bin", "/var", "/var/lib", "/var/lib/nikto", "/etc"}
    installed = {
        path: SimpleNamespace(st_uid=65534, st_mode=stat.S_IFDIR | 0o755) for path in directories
    }
    installed[lab.NIKTO_CONFIG] = SimpleNamespace(st_uid=65534, st_mode=stat.S_IFREG | 0o644)

    def installation_stat(path, *args, **kwargs):
        if str(path) in installed:
            return installed[str(path)]
        result = original_stat(path, *args, **kwargs)
        if lab.Path(path) == tmp_path:
            return SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
        return result

    monkeypatch.setattr(lab.os, "stat", installation_stat)
    return tmp_path, trusted, installed


def test_nikto_validates_installed_files_and_preserves_existing_xml(installed_nikto, monkeypatch):
    directory, trusted, _installed = installed_nikto

    def run(cwd):
        assert cwd == directory
        (cwd / "nikto.xml").write_text("<niktoscans/>", encoding="utf-8")
        return lab._nikto_completion(SUMMARY, 1)

    command = Mock(side_effect=run)
    monkeypatch.setattr(lab, "_nikto_process", command)
    assert lab._nikto_scan()["tool_exit_code"] == 1
    assert [call.args[0] for call in trusted.call_args_list] == [
        lab.NIKTO,
        lab.PERL,
        lab.NIKTO_SCRIPT,
    ]
    with pytest.raises(lab.LabError, match="existing scan output"):
        lab._nikto_scan()
    command.assert_called_once()
    assert (directory / "nikto.xml").read_text(encoding="utf-8") == "<niktoscans/>"
    envelope = json.loads((directory / "nikto.json").read_bytes())
    assert envelope == {
        "format": "nikto-xml-envelope-v1",
        "xml": "<niktoscans/>",
        "xml_sha256": hashlib.sha256(b"<niktoscans/>").hexdigest(),
        "completion": lab._nikto_completion(SUMMARY, 1),
    }
    assert not list(directory.glob(".nikto-envelope-*"))
    if lab.os.name == "posix":
        assert stat.S_IMODE((directory / "nikto.json").stat().st_mode) == 0o600


def test_nikto_existing_envelope_is_preserved_before_execution(installed_nikto, monkeypatch):
    directory, _, _ = installed_nikto
    existing = directory / "nikto.json"
    existing.write_bytes(b"TEST_ONLY_EXISTING_REPORT")
    command = Mock()
    monkeypatch.setattr(lab, "_nikto_process", command)
    with pytest.raises(lab.LabError, match="existing scan output"):
        lab._nikto_scan()
    command.assert_not_called()
    assert existing.read_bytes() == b"TEST_ONLY_EXISTING_REPORT"


@pytest.mark.parametrize("cause", ["partial", "error"])
def test_no_nikto_envelope_is_created_after_incomplete_execution(
    installed_nikto, monkeypatch, cause
):
    directory, _, _ = installed_nikto

    def incomplete(cwd):
        (cwd / "nikto.xml").write_bytes(b"<niktoscans/>")
        console = SUMMARY.replace("12 requests", "Scan terminated")
        if cause == "error":
            console = SUMMARY.replace("0 error(s)", "1 error(s)")
        return lab._nikto_completion(console, 0)

    monkeypatch.setattr(lab, "_nikto_process", incomplete)
    with pytest.raises(lab.LabError, match="error-free completion"):
        lab._nikto_scan()
    assert not (directory / "nikto.json").exists()
    assert (directory / "nikto.xml").read_bytes() == b"<niktoscans/>"


def test_nikto_envelope_is_atomic_exclusive_and_preserves_raw_xml(tmp_path, monkeypatch):
    xml = tmp_path / "nikto.xml"
    raw = b'<?xml version="1.0"?>\r\n<niktoscans>\xc3\xa9</niktoscans>\n'
    xml.write_bytes(raw)
    destination = tmp_path / "nikto.json"
    real_link = lab.os.link
    inspected = []

    def publish(source, target):
        assert not destination.exists()
        complete = json.loads(lab.Path(source).read_bytes())
        assert complete["xml"].encode("utf-8") == raw
        assert complete["xml_sha256"] == hashlib.sha256(raw).hexdigest()
        inspected.append(True)
        real_link(source, target)

    monkeypatch.setattr(lab.os, "link", publish)
    completion = lab._nikto_completion(SUMMARY, 1)
    lab._write_nikto_envelope(tmp_path, xml, completion)
    assert inspected == [True] and xml.read_bytes() == raw
    envelope = destination.read_bytes()
    monkeypatch.setattr(lab.os, "link", real_link)
    with pytest.raises(FileExistsError):
        lab._write_nikto_envelope(tmp_path, xml, completion)
    assert destination.read_bytes() == envelope
    assert not list(tmp_path.glob(".nikto-envelope-*"))
    assert destination.stat().st_nlink == 1


@pytest.mark.parametrize("problem", ["utf8", "size", "envelope_size"])
def test_invalid_or_unbounded_xml_cannot_create_an_envelope(tmp_path, monkeypatch, problem):
    xml = tmp_path / "nikto.xml"
    xml.write_bytes(b"\xff" if problem == "utf8" else b"<niktoscans/>")
    if problem == "size":
        monkeypatch.setattr(lab, "NIKTO_OUTPUT_LIMIT", 4)
    elif problem == "envelope_size":
        monkeypatch.setattr(lab, "NIKTO_OUTPUT_LIMIT", 20)
    with pytest.raises(lab.LabError):
        lab._write_nikto_envelope(tmp_path, xml, lab._nikto_completion(SUMMARY, 1))
    assert not (tmp_path / "nikto.json").exists()
    assert not list(tmp_path.glob(".nikto-envelope-*"))


@pytest.mark.parametrize("path", ["/var/lib/nikto", lab.NIKTO_CONFIG])
def test_nikto_rejects_user_writable_installation_before_execution(installed_nikto, path):
    _, _, installed = installed_nikto
    installed[path].st_mode |= 0o002
    with pytest.raises(lab.LabError, match="not be user-writable"):
        lab._nikto_scan()


def test_nikto_rejects_missing_xml_even_after_normal_tool_summary(installed_nikto, monkeypatch):
    monkeypatch.setattr(lab, "_nikto_process", lambda _: lab._nikto_completion(SUMMARY, 0))
    with pytest.raises(lab.LabError, match="bounded XML output"):
        lab._nikto_scan()


def test_nikto_flag_retains_namespace_guard_before_any_service(monkeypatch, capsys):
    def unverified(outer):
        raise lab.LabError("Refusing the host network namespace.")

    monkeypatch.setattr(lab, "verify_namespace", unverified)
    assert lab.main(["--outer-netns", "net:[111]", "--nikto-scan"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "FAILED"


@pytest.mark.parametrize("complete", [True, False])
def test_nikto_cli_reports_actual_completion_only_after_service_cleanup(
    monkeypatch, capsys, complete
):
    stopped = []
    monkeypatch.setattr(lab, "verify_namespace", lambda _: {"namespace": "net:[222]"})

    @contextmanager
    def service():
        try:
            yield
        finally:
            stopped.append(True)

    monkeypatch.setattr(lab, "lab_service", service)
    scan = Mock(
        return_value=lab._nikto_completion(SUMMARY, 1),
        side_effect=None if complete else lab.LabError("Nikto did not complete."),
    )
    monkeypatch.setattr(lab, "_nikto_scan", scan)
    assert lab.main(["--outer-netns", "net:[111]", "--nikto-scan"]) == (0 if complete else 1)
    assert stopped == [True]
    result = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert result["status"] == ("PASSED" if complete else "FAILED")
    if complete:
        assert result["tool_exit_code"] == 1
        assert result["lab_stopped"] and result["mode"] == "nikto-scan"


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_lab_http_methods_are_fixed_and_head_has_no_body(method):
    handler = object.__new__(lab.LabHandler)
    handler.path = "/"
    handler.send_response = Mock()
    handler.send_header = Mock()
    handler.end_headers = Mock()
    handler.wfile = io.BytesIO()
    getattr(handler, f"do_{method}")()
    handler.send_response.assert_called_once_with(200)
    headers = dict(call.args for call in handler.send_header.call_args_list)
    assert handler.wfile.getvalue() == (lab.BODY if method == "GET" else b"")
    if method == "OPTIONS":
        assert headers["Allow"] == "GET, HEAD, OPTIONS"
        assert headers["Content-Length"] == "0"
    else:
        assert headers["Content-Length"] == str(len(lab.BODY))
    assert headers["Connection"] == "close"
