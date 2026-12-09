"""Portable contracts. Execution state never substitutes for security evidence."""

import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol


class JobState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    INTERRUPTED = "interrupted"


class Conclusion(StrEnum):
    DETECTED = "detected"
    NOT_DETECTED = "not_detected"
    INCONCLUSIVE = "inconclusive"
    NOT_TESTED = "not_tested"


TRANSITIONS = {
    JobState.QUEUED: frozenset(
        {JobState.RUNNING, JobState.FAILED, JobState.CANCELLED, JobState.INTERRUPTED}
    ),
    JobState.RUNNING: frozenset(
        {
            JobState.COMPLETED,
            JobState.FAILED,
            JobState.CANCELLED,
            JobState.TIMED_OUT,
            JobState.INTERRUPTED,
        }
    ),
}
TERMINAL_STATES = frozenset(set(JobState) - set(TRANSITIONS))


def check_transition(previous: JobState, following: JobState) -> None:
    if following not in TRANSITIONS.get(previous, frozenset()):
        raise ValueError(f"Illegal job transition: {previous} -> {following}")


@dataclass(frozen=True)
class Profile:
    name: str
    tool: str
    target_kind: str
    timeout_seconds: int
    max_output_bytes: int = 1_048_576
    max_ports: int = 8
    max_attempts: int = 1
    concurrency: int = 1


# Policy limits, not guessed executable switches. Adapters must verify actual help/version.
PROFILES = {
    "nmap-connect": Profile("nmap-connect", "nmap", "network", 120),
    "nikto-web": Profile("nikto-web", "nikto", "web", 180, max_ports=1),
    "sqlmap-get": Profile("sqlmap-get", "sqlmap", "web", 180, max_ports=1),
    "hydra-ssh": Profile("hydra-ssh", "hydra", "ssh", 60, max_ports=1, max_attempts=6),
}


@dataclass(frozen=True)
class TargetSpec:
    kind: str
    address: str
    ports: tuple[int, ...]
    path: str = ""


def accepts_profile_target(adapter, target: TargetSpec) -> bool:
    """Match fixed scope before admission; the adapter still validates at execution."""
    profile = adapter.profile
    fixed_targets = getattr(adapter, "targets", None)
    return (
        profile.target_kind == target.kind
        and len(target.ports) <= profile.max_ports
        and (fixed_targets is None or target in fixed_targets)
    )


@dataclass(frozen=True)
class Finding:
    title: str
    tool_name: str
    tool_version: str
    target: str
    location: str
    category: str
    evidence: str
    source_id: str
    observed_at: str
    severity: str = "Unknown"
    severity_basis: str = "Not assessed"
    confidence: str = "Unknown"
    recommendation: str = "Review the evidence within the documented laboratory scope."
    references: tuple[str, ...] = ()
    verification_status: str = "unverified"


@dataclass(frozen=True)
class ParsedResult:
    conclusion: Conclusion
    explanation: str
    findings: tuple[Finding, ...] = ()
    observations: tuple[Finding, ...] = ()
    partial: bool = False
    parse_error: str | None = None

    def __post_init__(self):
        if (self.partial or self.parse_error) and self.conclusion == Conclusion.NOT_DETECTED:
            raise ValueError("Incomplete or invalid output cannot establish non-detection")
        if self.conclusion == Conclusion.DETECTED and not self.findings:
            raise ValueError("Detection requires a finding with source evidence")
        for item in (*self.findings, *self.observations):
            if not item.evidence.strip() or not item.source_id.strip():
                raise ValueError("Every result requires evidence and source identity")


@dataclass(frozen=True)
class CommandSpec:
    """Only adapters construct argv. No browser-supplied executable/options/files."""

    executable: Path
    arguments: tuple[str, ...]
    timeout_seconds: int
    max_output_bytes: int
    secret_values: tuple[str, ...] = field(default=(), repr=False)
    structured_output_name: str | None = None

    def __post_init__(self):
        if not self.executable.is_absolute():
            raise ValueError("An absolute operator-configured executable is required")
        if not 1 <= self.timeout_seconds <= 300:
            raise ValueError("Runtime limit must be between 1 and 300 seconds")
        if not 1 <= self.max_output_bytes <= 1_048_576:
            raise ValueError("Output limit must not exceed 1 MiB")
        if any("\x00" in arg for arg in self.arguments):
            raise ValueError("NUL is not permitted in arguments")
        if self.structured_output_name is not None and not re.fullmatch(
            r"[a-z][a-z0-9_-]{0,40}\.(?:xml|json)", self.structured_output_name
        ):
            raise ValueError("Structured output requires a fixed local XML/JSON filename")


class ToolAdapter(Protocol):
    name: str
    profile: Profile
    version: str
    parser_version: str

    def build_command(self, target: TargetSpec, profile: Profile, work_dir: Path) -> CommandSpec:
        """Use approved, worker-revalidated target and app-owned directory only."""
        ...

    def parse(self, output: bytes, *, source_id: str, tool_version: str) -> ParsedResult:
        """Untrusted, bounded structured output; incomplete data stays inconclusive."""
        ...
