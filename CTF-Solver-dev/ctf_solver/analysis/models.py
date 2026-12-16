"""Common structured analysis findings and challenge context."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    description: str
    evidence: dict[str, Any]
    source_file: str
    analysis_method: str
    confidence: float
    suggested_next_step: str
    finding_id: str = ""
    algorithm: str = ""
    input_artifact: str = ""
    transformation: list[str] = field(default_factory=list)
    parameters: dict[str, Any] = field(default_factory=dict)
    candidate_plaintext: str | None = None
    verification_status: str = "unverified"
    challenge_id: str = ""
    engine: str = ""
    observation: str = ""
    candidate_interpretation: str = ""
    dependencies: list[str] = field(default_factory=list)
    evidence_source: str = ""
    artifact_sha256: str = ""
    operation_id: str = ""
    timestamp: str = ""
    supporting_findings: list[str] = field(default_factory=list)
    contradicting_findings: list[str] = field(default_factory=list)
    related_hypotheses: list[str] = field(default_factory=list)
    independently_reproduced: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ChallengeContext:
    challenge_id: str
    original_files: list[str] = field(default_factory=list)
    extracted_files: list[str] = field(default_factory=list)
    file_hashes: dict[str, str] = field(default_factory=dict)
    reconnaissance: dict[str, Any] = field(default_factory=dict)
    selected_engines: list[str] = field(default_factory=list)
    tool_execution_history: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    candidate_flags: list[dict[str, Any]] = field(default_factory=list)
    verification_status: str = "unverified"
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    rejected_approaches: list[dict[str, Any]] = field(default_factory=list)
    analysis_history: list[dict[str, Any]] = field(default_factory=list)
    engine_status: dict[str, str] = field(default_factory=dict)
    investigations: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Hypothesis:
    """A testable investigation proposition; support is not proof."""
    hypothesis_id: str
    statement: str
    status: str = "proposed"
    rationale: str = ""
    supporting_findings: list[str] = field(default_factory=list)
    contradicting_findings: list[str] = field(default_factory=list)
    related_operations: list[str] = field(default_factory=list)
    evidence_source: str = ""
    artifact_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_finding(description: str, evidence: dict[str, Any], source_file: str, method: str,
                 confidence: float, next_step: str, *, algorithm: str = "", transformation: list[str] | None = None,
                 parameters: dict[str, Any] | None = None, candidate_plaintext: str | None = None,
                 verification_status: str = "unverified") -> Finding:
    return Finding(description, evidence, source_file, method, max(0.0, min(confidence, 1.0)), next_step,
                   algorithm=algorithm, input_artifact=source_file, transformation=transformation or [],
                   parameters=parameters or {}, candidate_plaintext=candidate_plaintext,
                   verification_status=verification_status)
