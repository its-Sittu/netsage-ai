"""
Unit tests for the Diagnostic Engine (src/engine.py) and JSON parsing utilities.
"""

import pytest
from src.utils import extract_json_from_text, load_cases
from src.models import LLMDiagnostic, Case, SeverityLevel
from src.engine import DiagnosticEngine
from src.checker import DeterministicChecker
from src.llm_client import LLMClient


def test_extract_json_direct():
    raw = '{"root_cause": "Subinterface down", "osi_layer": "Layer 2", "confidence": 0.95, "evidence": ["admin down"], "next_command": "show int", "fix_steps": ["no shut"]}'
    res = extract_json_from_text(raw)
    assert res is not None
    assert res["root_cause"] == "Subinterface down"
    assert res["confidence"] == 0.95


def test_extract_json_with_markdown_fences():
    raw = """
    Here is the diagnostic result:
    ```json
    {
      "root_cause": "Native VLAN mismatch",
      "osi_layer": "Layer 2 - Data Link",
      "confidence": 0.98,
      "evidence": ["CDP native vlan mismatch"],
      "next_command": "show interfaces trunk",
      "fix_steps": ["switchport trunk native vlan 99"]
    }
    ```
    Hope this helps!
    """
    res = extract_json_from_text(raw)
    assert res is not None
    assert res["root_cause"] == "Native VLAN mismatch"
    assert res["osi_layer"] == "Layer 2 - Data Link"


def test_extract_json_invalid():
    raw = "This is some plain text without any JSON structure."
    res = extract_json_from_text(raw)
    assert res is None


def test_llm_diagnostic_confidence_clamping():
    diag = LLMDiagnostic(
        root_cause="Test cause",
        osi_layer="Layer 3",
        confidence=1.5,  # Out of range, should clamp to 1.0
        evidence=["test"],
        next_command="show ip route",
        fix_steps=["exit"]
    )
    assert diag.confidence == 1.0


def test_diagnostic_engine_offline_fallback():
    checker = DeterministicChecker()
    # Mock LLM client with empty API key
    llm = LLMClient(api_key="")
    engine = DiagnosticEngine(checker=checker, llm_client=llm)

    test_case = Case(
        case_id="NET-001",
        symptom="PC1 cannot reach Server1 in VLAN 30",
        topology_note="Router1 -- Switch1",
        concept_tag="VLAN / Routing",
        severity=SeverityLevel.HIGH,
        show_outputs="GigabitEthernet0/0.30 is administratively down, line protocol is down",
        expected_fault="Subinterface admin down"
    )

    report = engine.run_case_diagnosis(test_case)
    assert report.source == "DETERMINISTIC_FALLBACK"
    assert report.deterministic_result.has_errors is True
    assert "INTERFACE_ADMIN_DOWN" in [m.rule for m in report.deterministic_result.matches]
    assert "administratively" in report.llm_diagnostic.root_cause.lower()
    assert len(report.llm_diagnostic.fix_steps) > 0
    assert any("no shutdown" in step.lower() for step in report.llm_diagnostic.fix_steps)


def test_net_001_demo_case_end_to_end():
    cases = load_cases()
    net_001 = [c for c in cases if c.case_id == "NET-001"][0]
    
    engine = DiagnosticEngine()
    report = engine.run_case_diagnosis(net_001)

    assert report.case_id == "NET-001"
    assert report.deterministic_result.status == "ERRORS_DETECTED"
    assert report.llm_diagnostic.confidence >= 0.75
    assert len(report.llm_diagnostic.evidence) > 0
    assert "GigabitEthernet0/0.30" in report.llm_diagnostic.next_command or "interfaces" in report.llm_diagnostic.next_command
