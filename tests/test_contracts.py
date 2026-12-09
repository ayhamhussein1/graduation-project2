from pathlib import Path

import pytest

from toolkit.contracts import (
    PROFILES,
    CommandSpec,
    Conclusion,
    JobState,
    ParsedResult,
    check_transition,
)


def test_retries_do_not_resurrect_finished_jobs():
    check_transition(JobState.QUEUED, JobState.RUNNING)
    check_transition(JobState.RUNNING, JobState.TIMED_OUT)
    for terminal in (
        JobState.COMPLETED,
        JobState.CANCELLED,
        JobState.FAILED,
        JobState.TIMED_OUT,
        JobState.INTERRUPTED,
    ):
        with pytest.raises(ValueError, match="Illegal"):
            check_transition(terminal, JobState.RUNNING)
    with pytest.raises(ValueError):
        check_transition(JobState.QUEUED, JobState.COMPLETED)


@pytest.mark.parametrize("details", [{"partial": True}, {"parse_error": "invalid XML"}])
def test_incomplete_output_cannot_be_clean(details):
    with pytest.raises(ValueError, match="non-detection"):
        ParsedResult(Conclusion.NOT_DETECTED, "Incomplete", **details)
    assert ParsedResult(Conclusion.INCONCLUSIVE, "Incomplete", **details)


def test_detection_requires_evidence():
    with pytest.raises(ValueError, match="finding"):
        ParsedResult(Conclusion.DETECTED, "No evidence")


def test_profile_limits_and_untrusted_command_paths():
    assert PROFILES["hydra-ssh"].max_attempts == 6
    with pytest.raises(ValueError, match="absolute"):
        CommandSpec(Path("user-program"), (), 10, 100)
    with pytest.raises(ValueError, match="Runtime"):
        CommandSpec(Path.cwd() / "program", (), 301, 100)
