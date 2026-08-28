"""
Unit tests for cases.csv dataset integrity.
"""

from pathlib import Path
import pytest
from src.utils import load_cases, get_data_dir
from src.models import Case, SeverityLevel


def test_cases_csv_exists():
    csv_path = get_data_dir() / "cases.csv"
    assert csv_path.exists(), "data/cases.csv must exist"


def test_cases_count_minimum():
    cases = load_cases()
    assert len(cases) >= 30, f"Expected at least 30 cases, found {len(cases)}"


def test_cases_unique_ids():
    cases = load_cases()
    case_ids = [c.case_id for c in cases]
    assert len(case_ids) == len(set(case_ids)), "All case_ids in cases.csv must be unique"


def test_case_fields_non_empty():
    cases = load_cases()
    for case in cases:
        assert case.case_id.strip() != "", "case_id cannot be empty"
        assert case.symptom.strip() != "", f"symptom cannot be empty for {case.case_id}"
        assert case.topology_note.strip() != "", f"topology_note cannot be empty for {case.case_id}"
        assert case.concept_tag.strip() != "", f"concept_tag cannot be empty for {case.case_id}"
        assert case.show_outputs.strip() != "", f"show_outputs cannot be empty for {case.case_id}"
        assert case.expected_fault.strip() != "", f"expected_fault cannot be empty for {case.case_id}"
        assert isinstance(case.severity, SeverityLevel)


def test_net_001_primary_demo_case():
    cases = load_cases()
    cases_dict = {c.case_id: c for c in cases}
    assert "NET-001" in cases_dict, "NET-001 must exist as the primary demo case"
    net_001 = cases_dict["NET-001"]
    assert "administratively down" in net_001.show_outputs.lower()
    assert "GigabitEthernet0/0.30" in net_001.show_outputs
