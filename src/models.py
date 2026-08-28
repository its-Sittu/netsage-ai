"""
Data models and type definitions for NetSage AI.
"""

from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field, field_validator


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DecisionType(str, Enum):
    APPROVED = "APPROVED"
    HUMAN_MODIFIED = "HUMAN_MODIFIED"
    REJECTED = "REJECTED"
    PENDING = "PENDING"


class RuleMatch(BaseModel):
    rule: str
    status: str = "ERRORS_DETECTED"
    severity: SeverityLevel
    evidence: str
    matched_pattern: Optional[str] = None
    description: Optional[str] = None
    suggested_commands: Optional[List[str]] = None


class DeterministicResult(BaseModel):
    status: str  # "ERRORS_DETECTED" | "CLEAN" | "INDETERMINATE"
    matches: List[RuleMatch] = Field(default_factory=list)
    summary: str = ""

    @property
    def has_errors(self) -> bool:
        return self.status == "ERRORS_DETECTED" and len(self.matches) > 0


class Case(BaseModel):
    case_id: str
    symptom: str
    topology_note: str
    concept_tag: str
    severity: SeverityLevel
    show_outputs: str
    expected_fault: str


class LLMDiagnostic(BaseModel):
    root_cause: str
    osi_layer: str
    confidence: float
    evidence: List[str]
    next_command: str
    fix_steps: List[str]

    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, v: float) -> float:
        if not (0.0 <= v <= 1.0):
            # Clamp or raise
            return max(0.0, min(1.0, float(v)))
        return float(v)


class DiagnosticReport(BaseModel):
    case_id: str
    symptom: str
    deterministic_result: DeterministicResult
    llm_diagnostic: LLMDiagnostic
    source: str = "LLM"  # "LLM" or "DETERMINISTIC_FALLBACK"
    agreement: bool = True
    created_at: str


class AuditEntry(BaseModel):
    timestamp: str
    case_id: str
    symptom: str
    root_cause: str
    osi_layer: str
    confidence: float
    deterministic_status: str
    triggered_rules: List[str] = Field(default_factory=list)
    llm_source: str
    proposed_commands: List[str] = Field(default_factory=list)
    decision: DecisionType
    modified_commands: Optional[List[str]] = None
    rejection_reason: Optional[str] = None
    deployment_simulated: bool = True
    operator: str = "Network_Engineer"


class SystemConfig(BaseModel):
    confidence_threshold: float = 0.75
    max_cases: int = 30
    llm_enabled: bool = True
    require_human_approval: bool = True
    allow_command_execution: bool = False
    audit_enabled: bool = True
    default_model: str = "gpt-4o-mini"
    api_timeout_seconds: int = 15
