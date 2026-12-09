"""Synthetic structured output checks; no external tool or network access."""

import hashlib
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from toolkit.contracts import CommandSpec
from toolkit.outputs import collect_structured


def specification(limit=4096):
    return CommandSpec(
        Path(sys.executable).absolute(),
        (),
        5,
        limit,
        secret_values=("TEST_ONLY_SECRET",),
        structured_output_name="nmap.xml",
    )


def test_structured_copy_is_redacted_bounded_and_has_traceable_hash(tmp_path):
    source = tmp_path / "nmap.xml"
    source.write_bytes(b"<inventory>TEST_ONLY_SECRET</inventory>")
    payload, provenance = collect_structured(specification(), tmp_path)
    assert b"TEST_ONLY_SECRET" not in payload
    assert source.read_bytes() == payload
    assert provenance["sha256"] == hashlib.sha256(payload).hexdigest()
    assert provenance["redacted"] is True
    assert provenance["filename"] == "nmap.xml"
    if os.name == "posix":
        assert source.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("mode", ["missing", "oversized", "directory"])
def test_missing_oversized_or_non_file_is_not_parsed(tmp_path, mode):
    path = tmp_path / "nmap.xml"
    if mode == "oversized":
        path.write_bytes(b"x" * 100)
    elif mode == "directory":
        path.mkdir()
    with pytest.raises((OSError, ValueError)):
        collect_structured(specification(32), tmp_path)


@pytest.mark.parametrize("name", ["../x.xml", "/x.xml", "sub/x.xml", "x\\y.xml", "raw.txt"])
def test_output_contract_rejects_paths_and_unapproved_formats(name):
    with pytest.raises(ValueError, match="fixed local"):
        CommandSpec(Path(sys.executable).absolute(), (), 1, 4096, structured_output_name=name)


@pytest.mark.skipif(os.name != "posix", reason="NOT_RUN: POSIX link/permission semantics")
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_link_cannot_expose_or_rewrite_a_file_outside_job_directory(tmp_path, kind):
    outside = tmp_path / "private.xml"
    outside.write_bytes(b"TEST_ONLY_SECRET")
    job = tmp_path / "job"
    job.mkdir(mode=0o700)
    if kind == "symlink":
        (job / "nmap.xml").symlink_to(outside)
    else:
        os.link(outside, job / "nmap.xml")
    with pytest.raises(ValueError):
        collect_structured(specification(), job)
    assert outside.read_bytes() == b"TEST_ONLY_SECRET"


def test_json_redaction_preserves_parseable_structure_and_opaque_provenance(tmp_path):
    source = tmp_path / "hydra.json"
    source.write_text(json.dumps({
        "console": "[ssh] login: synthetic password: TEST_ONLY_SECRET\nDone\n",
        "results": [{"password": "UNLISTED_CANARY", "login": "synthetic"}],
        "nested": {"Authorization": "Bearer PRIVATE_CANARY"},
        "sha256": "a" * 64,
    }), encoding="utf-8")
    spec = replace(specification(), structured_output_name="hydra.json")
    payload, provenance = collect_structured(spec, tmp_path)
    value = json.loads(payload)
    assert value["results"] == [{"password": "[REDACTED]", "login": "synthetic"}]
    assert value["console"].endswith("password: [REDACTED]\nDone\n")
    assert value["sha256"] == "a" * 64
    assert not any(canary in payload for canary in (
        b"TEST_ONLY_SECRET", b"UNLISTED_CANARY", b"PRIVATE_CANARY"
    ))
    assert source.read_bytes() == payload
    assert provenance["sha256"] == hashlib.sha256(payload).hexdigest()


@pytest.mark.parametrize("value", [b'{"x":1,"x":2}', b'{"password":"broken"', b'{"x":NaN}'])
def test_malformed_or_ambiguous_json_is_never_interpreted_as_clean(tmp_path, value):
    (tmp_path / "hydra.json").write_bytes(value)
    with pytest.raises(ValueError):
        collect_structured(replace(specification(), structured_output_name="hydra.json"), tmp_path)


def test_json_embedded_digest_keeps_actual_console_line_endings_when_no_secret_changes(tmp_path):
    console = "progress\rnext\r\ncomplete\n"
    original = {"console": console, "console_sha256": hashlib.sha256(console.encode()).hexdigest()}
    (tmp_path / "sqlmap.json").write_text(json.dumps(original), encoding="utf-8")
    payload, _ = collect_structured(
        replace(specification(), structured_output_name="sqlmap.json"), tmp_path
    )
    assert json.loads(payload) == original


def test_real_json_secret_redaction_never_forges_new_embedded_digest(tmp_path):
    console = "progress\rpassword: TEST_ONLY_SECRET\r\ncomplete\n"
    digest = hashlib.sha256(console.encode()).hexdigest()
    (tmp_path / "hydra.json").write_text(
        json.dumps({"console": console, "console_sha256": digest}), encoding="utf-8"
    )
    payload, _ = collect_structured(
        replace(specification(), structured_output_name="hydra.json"), tmp_path
    )
    value = json.loads(payload)
    assert "TEST_ONLY_SECRET" not in value["console"]
    assert value["console_sha256"] == digest
    assert hashlib.sha256(value["console"].encode()).hexdigest() != digest
