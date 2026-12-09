"""SYNTHETIC unit evidence; no Hydra execution or SSH listeners are permitted."""

import errno
import hashlib
import json
import os
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from toolkit import hydra_lab as hydra
from toolkit import lab_runner as lab
from toolkit.runner import redact_text

CANDIDATES = (
    "TEST_ONLY_CANDIDATE_ALPHA_9dfc2",
    "TEST_ONLY_CANDIDATE_BETA_a4ed3",
    "TEST_ONLY_CANDIDATE_GAMMA_657f4",
)
ABSENT = "TEST_ONLY_ABSENT_CANDIDATE_bf08a"


@pytest.fixture(autouse=True)
def no_real_process_or_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Ordinary unit tests cannot execute Hydra or create network services.")

    monkeypatch.setattr(hydra.subprocess, "Popen", forbidden)
    monkeypatch.setattr(hydra.socket, "socket", forbidden)
    monkeypatch.setattr(hydra.socket, "create_connection", forbidden)
    monkeypatch.setattr(hydra, "_paramiko", forbidden)


def fixture(scenario="success"):
    positive = scenario == "success"
    port = hydra.PORTS[scenario]
    count = 1 if positive else 0
    console = (
        "Hydra v9.5 SYNTHETIC TEST ONLY\n"
        "Hydra SYNTHETIC banner contains words: military or secret service organizations.\n"
    )
    if positive:
        console += (
            f"[{port}][ssh] host: 127.0.0.1   login: toolkit-lab   password: {CANDIDATES[1]}\n"
        )
    console += (
        f"1 of 1 target {'successfully ' if positive else ''}completed, "
        f"{count} valid password found\n"
        "Hydra (https://example.invalid/SYNTHETIC_ONLY) finished at SYNTHETIC_TIME\n"
    )
    structured = {
        "generator": {
            "software": "Hydra",
            "version": "v9.5",
            "server": "127.0.0.1",
            "service": "ssh",
            "jsonoutputversion": "1.00",
            "commandline": (
                "/usr/bin/hydra -l toolkit-lab -P /proc/self/fd/4 -t 1 -f -I -K -4 -w 3 -W 1 "
                f"-s {port} -o /proc/self/fd/5 -b jsonv1 127.0.0.1 ssh"
            ),
        },
        "results": [
            {
                "port": port,
                "service": "ssh",
                "host": "127.0.0.1",
                "login": "toolkit-lab",
                "password": CANDIDATES[1],
            }
        ]
        if positive
        else [],
        "success": True,
        "errormessages": [],
        "quantityfound": count,
    }
    audit = [
        {"username": "toolkit-lab", "candidate_index": 1, "accepted": False},
        {"username": "toolkit-lab", "candidate_index": 2, "accepted": positive},
    ]
    if not positive:
        audit.append({"username": "toolkit-lab", "candidate_index": 3, "accepted": False})
    return console, structured, audit


def make_envelope(scenario="success", transform=None):
    console, structured, audit = fixture(scenario)
    if transform:
        console = transform(console, structured, audit)
    return hydra.envelope(
        console,
        json.dumps(structured).encode(),
        0,
        scenario,
        CANDIDATES,
        CANDIDATES[1] if scenario == "success" else ABSENT,
        audit,
    )


@pytest.mark.parametrize("scenario", ["success", "exhausted"])
def test_generated_credentials_are_fresh_small_and_scenario_controlled(scenario):
    first, accepted = hydra.create_credentials(scenario)
    second, _ = hydra.create_credentials(scenario)
    assert len(first) == len(set(first)) == 3
    assert set(first).isdisjoint(second)
    assert all(len(value) >= 32 and "\n" not in value for value in first)
    assert (accepted == first[1]) if scenario == "success" else accepted not in first


def test_audit_records_candidate_indices_without_credentials():
    audit = hydra.AuthenticationAudit(CANDIDATES, CANDIDATES[1])
    assert audit.attempt(hydra.USERNAME, CANDIDATES[0]) is False
    assert audit.attempt(hydra.USERNAME, CANDIDATES[1]) is True
    assert audit.rows == fixture()[2]
    assert not audit.violation
    assert all(value not in json.dumps(audit.rows) for value in CANDIDATES)
    audit.reset()
    assert not audit.rows and not audit.violation


@pytest.mark.parametrize("problem", ["username", "candidate", "limit"])
def test_audit_rejects_wrong_identity_unknown_list_entry_and_hard_limit(problem):
    audit = hydra.AuthenticationAudit(CANDIDATES, ABSENT)
    if problem == "username":
        assert not audit.attempt("other", CANDIDATES[0])
    elif problem == "candidate":
        assert not audit.attempt(hydra.USERNAME, "TEST_ONLY_OUTSIDE_LIST")
    else:
        for _ in range(hydra.AUTH_HARD_LIMIT + 1):
            assert not audit.attempt(hydra.USERNAME, CANDIDATES[0])
        assert len(audit.rows) == hydra.AUTH_HARD_LIMIT
    assert audit.violation


def test_ssh_interface_denies_all_channels_and_nonpassword_authentication():
    paramiko = SimpleNamespace(
        ServerInterface=object,
        AUTH_SUCCESSFUL=0,
        AUTH_FAILED=2,
        OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED=1,
    )
    audit = hydra.AuthenticationAudit(CANDIDATES, CANDIDATES[1])
    interface = hydra._server_interface(paramiko, audit)
    assert interface.get_allowed_auths(hydra.USERNAME) == "password"
    assert interface.check_auth_none(hydra.USERNAME) == 2
    assert interface.check_auth_publickey(hydra.USERNAME, object()) == 2
    assert interface.check_auth_password(hydra.USERNAME, CANDIDATES[0]) == 2
    assert interface.check_auth_password(hydra.USERNAME, CANDIDATES[1]) == 0
    for kind in ("session", "direct-tcpip", "forwarded-tcpip", "x11"):
        assert interface.check_channel_request(kind, 0) == 1
    assert interface.check_channel_direct_tcpip_request(0, ("127.0.0.1", 1), ("127.0.0.1", 2)) == 1
    assert interface.check_global_request("tcpip-forward", None) is False
    assert interface.check_channel_shell_request(None) is False
    assert interface.check_channel_exec_request(None, b"TEST_ONLY_COMMAND") is False
    assert interface.check_channel_subsystem_request(None, "sftp") is False
    assert interface.check_channel_pty_request(None) is False


@pytest.mark.parametrize("scenario", ["success", "exhausted"])
def test_completion_agrees_with_console_json_and_server_audit_and_redacts_all_secrets(scenario):
    result = make_envelope(scenario)
    rendered = json.dumps(result)
    assert all(value not in rendered for value in (*CANDIDATES, ABSENT))
    completion = result["completion"]
    assert (
        completion["normal_end"] and completion["secret_redacted"] and completion["canaries_absent"]
    )
    assert completion["attempt_limit"] == 3
    assert completion["attempts"] == (2 if scenario == "success" else 3)
    assert completion["successes"] == (1 if scenario == "success" else 0)
    assert completion["secret_values_checked"] == (3 if scenario == "success" else 4)
    for key in ("console", "hydra"):
        assert hashlib.sha256(result[key].encode()).hexdigest() == result[key + "_sha256"]
        assert redact_text(result[key]) == result[key]
    if scenario == "success":
        assert json.loads(result["hydra"])["results"][0]["password"] == "[REDACTED]"
        assert "credential: [REDACTED]" in result["console"]
    assert "valid credential found" in result["console"]


@pytest.mark.parametrize(
    "problem",
    [
        "error",
        "version",
        "host",
        "port",
        "login",
        "wrong_secret",
        "json_count",
        "audit_count",
        "audit_order",
        "audit_no_success",
        "console_count",
        "missing_end",
        "restore",
    ],
)
def test_inconsistent_or_incomplete_hydra_output_never_becomes_a_clean_result(problem):
    def tamper(console, structured, audit):
        if problem == "error":
            structured["success"] = False
        elif problem == "version":
            structured["generator"]["version"] = "v9.6"
        elif problem in {"host", "port", "login", "wrong_secret"}:
            key = "password" if problem == "wrong_secret" else problem
            structured["results"][0][key] = 22 if problem == "port" else "TEST_ONLY_WRONG"
        elif problem == "json_count":
            structured["quantityfound"] = 0
        elif problem == "audit_count":
            audit.extend(audit[:])
        elif problem == "audit_order":
            audit.reverse()
        elif problem == "audit_no_success":
            audit[-1]["accepted"] = False
        elif problem == "console_count":
            console = console.replace("1 valid password", "0 valid password")
        elif problem == "missing_end":
            console = console.split("Hydra (https:")[0]
        else:
            console += "[WARNING] Writing restore file\n"
        return console

    with pytest.raises(lab.LabError, match="did not agree"):
        make_envelope(transform=tamper)


def test_exhaustion_requires_every_generated_candidate_to_have_been_attempted():
    console, structured, audit = fixture("exhausted")
    with pytest.raises(lab.LabError):
        hydra.envelope(
            console, json.dumps(structured).encode(), 0, "exhausted", CANDIDATES, ABSENT, audit[:2]
        )


def test_redaction_hides_known_secret_truncated_tail_and_unrecognized_password_field():
    text = (
        f"unlabelled: {CANDIDATES[1]}\r\npassword: TEST_ONLY_UNRECOGNIZED\n"
        f"partial: {CANDIDATES[0][:14]}"
    )
    clean = hydra.redact_console(text, CANDIDATES)
    assert "TEST_ONLY" not in clean and "UNRECOGNIZED" not in clean
    assert clean.endswith("[REDACTED]") and "\r" not in clean


def test_fixed_argv_has_only_bounded_ssh_and_memory_paths():
    command = hydra.hydra_arguments(18022, 8, 9)
    assert command == [
        "/usr/bin/hydra",
        "-l",
        "toolkit-lab",
        "-P",
        "/proc/self/fd/8",
        "-t",
        "1",
        "-f",
        "-I",
        "-K",
        "-4",
        "-w",
        "3",
        "-W",
        "1",
        "-s",
        "18022",
        "-o",
        "/proc/self/fd/9",
        "-b",
        "jsonv1",
        "127.0.0.1",
        "ssh",
    ]
    with pytest.raises(lab.LabError):
        hydra.hydra_arguments(22, 8, 9)


@pytest.mark.skipif(
    not hasattr(os, "memfd_create"),
    reason="Linux memfd/deleted-directory verification requires Linux",
)
def test_credentials_results_and_restore_directory_are_anonymous_memory_only(tmp_path):
    with hydra.memory_files(tmp_path, CANDIDATES) as descriptors:
        candidates, result, directory = descriptors
        assert os.read(candidates, 4096).decode().splitlines() == list(CANDIDATES)
        os.write(result, b"TEST_ONLY_IN_MEMORY_RESULT")
        assert os.fstat(result).st_size == len(b"TEST_ONLY_IN_MEMORY_RESULT")
        with pytest.raises(FileNotFoundError):
            descriptor = os.open("hydra.restore", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=directory)
            os.close(descriptor)
        assert not list(tmp_path.iterdir())
    for descriptor in descriptors:
        with pytest.raises(OSError) as failure:
            os.fstat(descriptor)
        assert failure.value.errno == errno.EBADF
    assert not list(tmp_path.iterdir())


def test_sanitized_envelope_publishes_exclusively_without_secret_artifacts(tmp_path):
    envelope = make_envelope()
    hydra._publish(tmp_path, envelope)
    path = tmp_path / "hydra.json"
    assert json.loads(path.read_bytes()) == envelope
    original = path.read_bytes()
    with pytest.raises(FileExistsError):
        hydra._publish(tmp_path, {"replacement": True})
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]
    assert all(value.encode() not in original for value in CANDIDATES)


def test_hydra_dispatch_cannot_run_before_namespace_guard(monkeypatch, capsys):
    monkeypatch.setattr(
        lab, "verify_namespace", Mock(side_effect=lab.LabError("Host namespace refused"))
    )
    monkeypatch.setattr(hydra, "run", lambda *a: pytest.fail("guard was bypassed"))
    for mode in ("--hydra-preflight", "--hydra-success", "--hydra-exhausted"):
        assert lab.main(["--outer-netns", "net:[111]", mode]) == 1
        assert json.loads(capsys.readouterr().out)["status"] == "FAILED"
